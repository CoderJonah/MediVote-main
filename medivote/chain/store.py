"""The append-only block store: final blocks on disk, each with its commit.

Only final blocks get in: ``append`` runs ``check_block`` against the current
tip and requires a valid commit for exactly that block before it writes a
byte.  Nothing is ever rewritten or deleted.

On disk, inside the store directory::

    LOCK                 held with flock() while a process has the store open
    store.json           format version, chain id and genesis hash
    blocks-000001.seg    records, appended; a new segment starts when one is full

A record is one block and its commit::

    4 bytes   magic  ff 4d 56 42            (0xff never occurs in the JSON payload)
    4 bytes   payload length, big endian
    8 bytes   header check: tagged SHA-256 of the 8 bytes above, truncated
    32 bytes  checksum: tagged SHA-256 of the payload
    payload   canonical JSON {"block": ..., "commit": ...}

Durability: a record is written and fsynced before ``append`` returns, and a
new segment file is made durable in its directory before it is used.  If a
write or fsync fails the store refuses further appends until it is reopened,
because the state of the file is then unknown.

Recovery on open distinguishes an append that never completed from damage:

* The last segment may end in an incomplete record: the beginning of a record
  header, or a valid header followed by fewer payload bytes than it declares.
  That is what a crash during ``append`` leaves behind.  It is truncated, and
  the number of bytes removed is reported in ``recovered_bytes``.
* A final record that is damaged in any other way (bad header, or complete
  with a failing checksum) is treated the same way only if it contains an
  all-zero 512-byte-aligned chunk, the mark of a file whose size was extended
  but whose data never reached the disk.  The JSON payload cannot contain a
  zero byte, so written data never looks like that.
* Before anything is truncated the bytes that would go are searched for a
  complete, checksummed record.  If one is found the damage is in front of
  committed data and nothing is removed.
* Everything else (a bad checksum or header anywhere, a record that does not
  decode, a block or commit that does not verify, a missing segment) raises
  ``StorageError``.  The store never repairs or drops committed data.

Not detectable here: the loss of whole records from the end of the log (a
file truncated exactly at a record boundary, or a missing last segment) looks
like a shorter chain.  Whoever relies on the height must compare it with what
they already know (consensus state, backups, peers).  For the same reason
``recovered_bytes`` deserves a look after every open: a committed final record
that later lost a sector to zeros cannot be told apart from an append that
never completed, and is truncated like one.

``verify="full"`` re-runs ``check_block`` and commit verification for every
block on open.  ``verify="fast"`` checks the checksums and every hash link
(heights, ``prev_hash``, ``tx_root``, ``last_commit_hash``, and that each
commit names its block) but no signatures.
"""

from __future__ import annotations

import fcntl
import os
import re
import threading
from types import TracebackType
from typing import Iterator, Optional, Union

from ..codec import MAX_SAFE_INT, canonical_bytes, canonical_loads, tagged_hash, to_hex
from ..crypto.merkle import merkle_proof
from ..errors import ChainError, EncodingError, MediVoteError, StorageError
from .block import (
    Block,
    check_block,
    commit_finalises,
    commit_hash,
    commit_is_well_formed,
    compute_tx_root,
)
from .commit import HASH_BYTES, Commit
from .genesis import (
    BLOCK_OVERHEAD_BYTES,
    Genesis,
    fsync_directory,
    read_file_bounded,
    write_file_atomic,
)

FORMAT_VERSION = 1
DEFAULT_SEGMENT_BYTES = 64 * 1024 * 1024
MAX_SEGMENT_BYTES = 1024 * 1024 * 1024

MAGIC = b"\xffMVB"
HEADER_BYTES = 48
SECTOR_BYTES = 512

_LOCK_NAME = "LOCK"
_META_NAME = "store.json"
_SEGMENT_RE = re.compile(r"blocks-([0-9]{6})\.seg")
_MAX_SEGMENTS = 999_999
_TAG_HEADER = "medivote/store/header"
_TAG_RECORD = "medivote/store/record"

_OK = "ok"
_SHORT_HEADER = "the record header is incomplete"
_BAD_HEADER = "the record header is damaged"
_BAD_LENGTH = "the record length is impossible"
_SHORT_PAYLOAD = "the record is incomplete"
_BAD_CHECKSUM = "the record checksum does not match"


class NotFound(StorageError, LookupError):
    """The requested height, block or transaction position is not in the store."""


def _frame(payload: bytes) -> bytes:
    """The bytes of one record."""
    prefix = MAGIC + len(payload).to_bytes(4, "big")
    return prefix + tagged_hash(_TAG_HEADER, prefix)[:8] + tagged_hash(_TAG_RECORD, payload) + payload


def _parse_record(data: bytes, offset: int, max_payload: int) -> tuple[str, int]:
    """Examine the record at ``offset``: ``(status, payload length)``; length is 0 unless known.

    An incomplete header is reported as ``_SHORT_HEADER`` only if the bytes that
    are there are the beginning of a header this store could have written.
    """
    head = data[offset : offset + HEADER_BYTES]
    magic, check = head[:4], head[8:16]
    if magic != MAGIC[: len(magic)]:
        return _BAD_HEADER, 0
    if len(head) >= 8:
        if check != tagged_hash(_TAG_HEADER, head[:8])[:8][: len(check)]:
            return _BAD_HEADER, 0
        if not 1 <= int.from_bytes(head[4:8], "big") <= max_payload:
            return _BAD_LENGTH, 0
    if len(head) < HEADER_BYTES:
        return _SHORT_HEADER, 0
    length = int.from_bytes(head[4:8], "big")
    start = offset + HEADER_BYTES
    if len(data) - start < length:
        return _SHORT_PAYLOAD, length
    if data[offset + 16 : start] != tagged_hash(_TAG_RECORD, data[start : start + length]):
        return _BAD_CHECKSUM, length
    return _OK, length


def _has_unwritten_chunk(data: bytes, start: int, end: int) -> bool:
    """True iff some sector-aligned chunk of ``data[start:end]`` is entirely zero."""
    position = start
    while position < end:
        boundary = min(end, (position // SECTOR_BYTES + 1) * SECTOR_BYTES)
        if data.count(0, position, boundary) == boundary - position:
            return True
        position = boundary
    return False


def _complete_record_after(data: bytes, start: int, max_payload: int) -> bool:
    """True iff a complete record with a valid checksum begins at or after ``start``."""
    position = data.find(MAGIC, start)
    while position != -1:
        if _parse_record(data, position, max_payload)[0] == _OK:
            return True
        position = data.find(MAGIC, position + 1)
    return False


def _is_torn_tail(data: bytes, offset: int, max_payload: int) -> bool:
    """Decide whether ``data[offset:]`` is an append that never completed (see module docstring)."""
    status, length = _parse_record(data, offset, max_payload)
    end = len(data)
    if status in (_SHORT_HEADER, _SHORT_PAYLOAD):
        torn = True
    elif status == _BAD_CHECKSUM:
        torn = offset + HEADER_BYTES + length == end and _has_unwritten_chunk(data, offset, end)
    elif status == _BAD_HEADER:
        torn = _has_unwritten_chunk(data, offset, end)
    else:
        torn = False
    return torn and not _complete_record_after(data, offset + 1, max_payload)


class _Index:
    """What the store knows in memory about the records on disk."""

    def __init__(self, genesis: Genesis) -> None:
        self.locations: list[tuple[int, int, int]] = []  # height - 1 -> (segment, offset, payload length)
        self.by_hash: dict[bytes, int] = {}
        self.txs: dict[bytes, tuple[int, int]] = {}
        self.tip_hash = genesis.hash()
        self.tip_time_ms = genesis.genesis_time_ms
        self.segment = 0  # number of the last segment file; 0 when there is none
        self.segment_size = 0

    @property
    def height(self) -> int:
        return len(self.locations)

    def add(self, block: Block, segment: int, offset: int, length: int) -> None:
        height = block.header.height
        self.locations.append((segment, offset, length))
        self.by_hash[block.hash()] = height
        for position, tx in enumerate(block.txs):
            self.txs.setdefault(tx.tx_id, (height, position))  # the earliest occurrence wins
        self.tip_hash = block.hash()
        self.tip_time_ms = block.header.time_ms


class BlockStore:
    """An append-only store of final blocks.  Safe to share between threads of one process."""

    def __init__(
        self,
        directory: Union[str, "os.PathLike[str]"],
        genesis: Genesis,
        *,
        verify: str = "full",
        segment_bytes: int = DEFAULT_SEGMENT_BYTES,
    ) -> None:
        if not isinstance(genesis, Genesis):
            raise TypeError("genesis must be a Genesis")
        if verify not in ("full", "fast"):
            raise ValueError('verify must be "full" or "fast"')
        if isinstance(segment_bytes, bool) or not isinstance(segment_bytes, int):
            raise TypeError("segment_bytes must be an integer")
        if not 1 <= segment_bytes <= MAX_SEGMENT_BYTES:
            raise ValueError("segment_bytes out of range")
        self.directory = os.fspath(directory)
        self.genesis = genesis
        self.recovered_bytes = 0
        self._segment_bytes = segment_bytes
        self._max_payload = genesis.params.max_block_bytes + BLOCK_OVERHEAD_BYTES
        self._lock = threading.RLock()
        self._lock_fd: Optional[int] = None
        self._append_fd: Optional[int] = None
        self._closed = False
        self._failed: Optional[str] = None
        self._index = _Index(genesis)
        try:
            self._open(full=verify == "full")
        except BaseException:
            self.close()
            raise

    # -- opening -------------------------------------------------------------

    def _open(self, *, full: bool) -> None:
        try:
            if not os.path.isdir(self.directory):
                os.makedirs(self.directory, exist_ok=True)
                fsync_directory(os.path.dirname(os.path.abspath(self.directory)))
            self._lock_fd = os.open(os.path.join(self.directory, _LOCK_NAME), os.O_RDWR | os.O_CREAT, 0o644)
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise StorageError(f"block store {self.directory} is already open elsewhere") from exc
            self._check_meta()
            self._index = self._replay(recover=True, full=full)
            if self._index.segment:
                self._append_fd = os.open(self._segment_path(self._index.segment), os.O_WRONLY | os.O_APPEND)
        except OSError as exc:
            raise StorageError(f"could not open block store {self.directory}: {exc}") from exc

    def _check_meta(self) -> None:
        path = os.path.join(self.directory, _META_NAME)
        expected = {
            "chain_id": self.genesis.chain_id,
            "format": FORMAT_VERSION,
            "genesis_hash": to_hex(self.genesis.hash()),
        }
        if not os.path.exists(path):
            if self._segment_numbers():
                raise StorageError(f"block store {self.directory} has block files but no {_META_NAME}")
            write_file_atomic(path, canonical_bytes(expected))
            return
        try:
            found = canonical_loads(read_file_bounded(path, 4096))
        except EncodingError as exc:
            raise StorageError(f"{path} is damaged: {exc}") from exc
        if not isinstance(found, dict) or set(found) != set(expected):
            raise StorageError(f"{path} is damaged: unexpected content")
        if found["format"] != FORMAT_VERSION or isinstance(found["format"], bool):
            raise StorageError(f"{path}: unsupported store format {found['format']!r}")
        if found["genesis_hash"] != expected["genesis_hash"] or found["chain_id"] != expected["chain_id"]:
            raise StorageError(
                f"block store {self.directory} belongs to a different genesis document "
                f"(chain {found['chain_id']!r}, genesis hash {found['genesis_hash']!r})"
            )

    def _segment_path(self, number: int) -> str:
        return os.path.join(self.directory, f"blocks-{number:06d}.seg")

    def _segment_numbers(self) -> list[int]:
        numbers = []
        for name in os.listdir(self.directory):
            match = _SEGMENT_RE.fullmatch(name)
            if match:
                numbers.append(int(match.group(1)))
        numbers.sort()
        if numbers != list(range(1, len(numbers) + 1)):
            raise StorageError(f"block store {self.directory} is missing a segment file (found {numbers})")
        return numbers

    def _read_segment(self, number: int) -> bytes:
        try:
            with open(self._segment_path(number), "rb") as handle:
                return handle.read()
        except OSError as exc:
            raise StorageError(f"could not read {self._segment_path(number)}: {exc}") from exc

    def _replay(self, *, recover: bool, full: bool) -> _Index:
        """Read every record from disk into a fresh index, verifying as it goes."""
        index = _Index(self.genesis)
        numbers = self._segment_numbers()
        for number in numbers:
            data = self._read_segment(number)
            name = os.path.basename(self._segment_path(number))
            offset = 0
            while offset < len(data):
                status, length = _parse_record(data, offset, self._max_payload)
                if status != _OK:
                    if recover and number == numbers[-1] and _is_torn_tail(data, offset, self._max_payload):
                        self._truncate(number, offset)
                        self.recovered_bytes += len(data) - offset
                        break
                    raise StorageError(f"{name}: at offset {offset} {status}")
                start = offset + HEADER_BYTES
                block, commit = self._decode_payload(data[start : start + length], f"{name}: at offset {offset}")
                try:
                    self._check_next(index, block, commit, full=full)
                except ChainError as exc:
                    raise StorageError(
                        f"{name}: at offset {offset} the stored block fails verification: {exc}"
                    ) from exc
                index.add(block, number, offset, length)
                offset = start + length
            index.segment = number
            index.segment_size = offset
        return index

    def _truncate(self, number: int, size: int) -> None:
        fd = os.open(self._segment_path(number), os.O_WRONLY)
        try:
            os.ftruncate(fd, size)
            os.fsync(fd)
        finally:
            os.close(fd)

    def _decode_payload(self, payload: bytes, where: str) -> tuple[Block, Commit]:
        try:
            obj = canonical_loads(payload, max_bytes=self._max_payload)
            if not isinstance(obj, dict) or set(obj) != {"block", "commit"}:
                raise ChainError("not a block record")
            return Block.from_obj(obj["block"]), Commit.from_obj(obj["commit"])
        except MediVoteError as exc:
            raise StorageError(f"{where} the record does not decode: {exc}") from exc

    def _check_next(self, index: _Index, block: object, commit: object, *, full: bool) -> None:
        """Raise ``ChainError`` unless ``(block, commit)`` is the next final block after ``index``."""
        if not isinstance(block, Block):
            raise ChainError("not a block")
        height = index.height + 1
        if block.header.height != height:
            raise ChainError(f"block has height {block.header.height}, the next height is {height}")
        if full:
            check_block(
                block, genesis=self.genesis, prev_hash=index.tip_hash, prev_time_ms=index.tip_time_ms
            )
            if not commit_finalises(commit, self.genesis, height, block.hash()):
                raise ChainError(f"the commit does not finalise block {height}")
            return
        if block.header.chain_id != self.genesis.chain_id:
            raise ChainError("block is for another chain")
        if block.header.prev_hash != index.tip_hash:
            raise ChainError("block does not extend the previous block (prev_hash mismatch)")
        if block.header.tx_root != compute_tx_root(block.txs):
            raise ChainError("tx_root does not match the transactions")
        if block.header.last_commit_hash != commit_hash(block.last_commit):
            raise ChainError("last_commit_hash does not match the last commit")
        if (
            not commit_is_well_formed(commit)
            or not isinstance(commit, Commit)
            or commit.height != height
            or commit.block_hash != block.hash()
        ):
            raise ChainError(f"the commit does not name block {height}")

    # -- state ---------------------------------------------------------------

    @property
    def height(self) -> int:
        """Height of the last block; 0 when the store is empty."""
        return self._index.height

    @property
    def tip_hash(self) -> bytes:
        """Hash of the last block; the genesis hash when the store is empty."""
        return self._index.tip_hash

    def _require_open(self) -> None:
        if self._closed:
            raise StorageError("the block store is closed")

    # -- writing -------------------------------------------------------------

    def append(self, block: Block, commit: Commit) -> None:
        """Verify and durably store the next final block.

        Raises ``ChainError`` if the block or commit is not acceptable (nothing
        is written) and ``StorageError`` if it could not be stored safely.
        """
        with self._lock:
            self._require_open()
            if self._failed is not None:
                raise StorageError(f"an earlier write failed ({self._failed}); reopen the store")
            self._check_next(self._index, block, commit, full=True)
            assert isinstance(block, Block) and isinstance(commit, Commit)
            payload = b'{"block":' + block.encode() + b',"commit":' + canonical_bytes(commit.to_obj()) + b"}"
            if len(payload) > self._max_payload:
                raise StorageError("block record is larger than the store allows")
            record = _frame(payload)
            index = self._index
            try:
                # Safety net: never add to a log whose last file is not what this store wrote.
                if self._append_fd is not None and os.fstat(self._append_fd).st_size != index.segment_size:
                    raise OSError("the segment file changed size behind the store")
                if index.segment == 0 or (
                    index.segment_size and index.segment_size + len(record) > self._segment_bytes
                ):
                    self._start_segment()  # a new, empty file (created exclusively)
                assert self._append_fd is not None
                view = memoryview(record)
                while view:
                    view = view[os.write(self._append_fd, view) :]
                os.fsync(self._append_fd)
            except OSError as exc:
                self._failed = str(exc)
                raise StorageError(f"could not store block {block.header.height}: {exc}") from exc
            index.add(block, index.segment, index.segment_size, len(payload))
            index.segment_size += len(record)

    def _start_segment(self) -> None:
        number = self._index.segment + 1
        if number > _MAX_SEGMENTS:
            raise OSError("too many segment files")
        fd = os.open(self._segment_path(number), os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL, 0o644)
        try:
            fsync_directory(self.directory)
        except OSError:
            os.close(fd)
            raise
        if self._append_fd is not None:
            os.close(self._append_fd)
        self._append_fd = fd
        self._index.segment = number
        self._index.segment_size = 0

    # -- reading -------------------------------------------------------------

    def _read(self, height: int) -> tuple[Block, Commit]:
        with self._lock:
            self._require_open()
            if isinstance(height, bool) or not isinstance(height, int) or not 1 <= height <= self._index.height:
                raise NotFound(f"no block at height {height!r}")
            segment, offset, length = self._index.locations[height - 1]
            path = self._segment_path(segment)
            try:
                with open(path, "rb") as handle:
                    handle.seek(offset)
                    data = handle.read(HEADER_BYTES + length)
            except OSError as exc:
                raise StorageError(f"could not read {path}: {exc}") from exc
            status, found = _parse_record(data, 0, self._max_payload)
            where = f"{os.path.basename(path)}: at offset {offset}"
            if status != _OK or found != length:
                raise StorageError(f"{where} {status if status != _OK else _BAD_LENGTH}")
            block, commit = self._decode_payload(data[HEADER_BYTES:], where)
            if block.header.height != height or self._index.by_hash.get(block.hash()) != height:
                raise StorageError(f"{where} the record is not block {height}")
            return block, commit

    def get_block(self, height: int) -> Block:
        """The block at ``height``; raises ``NotFound`` if there is none."""
        return self._read(height)[0]

    def get_commit(self, height: int) -> Commit:
        """The commit stored with the block at ``height``; raises ``NotFound`` if there is none."""
        return self._read(height)[1]

    def get_block_by_hash(self, block_hash: bytes) -> Optional[Block]:
        with self._lock:
            self._require_open()
            if not isinstance(block_hash, bytes) or len(block_hash) != HASH_BYTES:
                return None
            height = self._index.by_hash.get(block_hash)
            return None if height is None else self._read(height)[0]

    def find_tx(self, tx_id: bytes) -> Optional[tuple[int, int]]:
        """``(height, position)`` of the first block that contains the transaction, or ``None``."""
        with self._lock:
            self._require_open()
            if not isinstance(tx_id, bytes):
                return None
            return self._index.txs.get(tx_id)

    def tx_proof(self, height: int, position: int) -> list[bytes]:
        """Merkle proof that the transaction at ``position`` is under ``header.tx_root``.

        Check it with ``verify_merkle_proof(header.tx_root, tx.encode(), position,
        len(block.txs), proof)``.
        """
        block = self.get_block(height)
        if isinstance(position, bool) or not isinstance(position, int) or not 0 <= position < len(block.txs):
            raise NotFound(f"block {height} has no transaction at position {position!r}")
        return merkle_proof([tx.encode() for tx in block.txs], position)

    def iter_blocks(self, start: int = 1) -> Iterator[tuple[Block, Commit]]:
        """Blocks and their commits from ``start`` up to the tip, in order."""
        self._require_open()
        if isinstance(start, bool) or not isinstance(start, int) or not 1 <= start <= MAX_SAFE_INT:
            raise NotFound(f"block heights start at 1, not {start!r}")

        def blocks() -> Iterator[tuple[Block, Commit]]:
            height = start
            while height <= self._index.height:
                yield self._read(height)
                height += 1

        return blocks()

    def verify_all(self) -> None:
        """Re-read the whole store from disk and fully verify every block and commit.

        Raises ``StorageError`` if anything on disk is damaged, fails
        verification or differs from what this store has in memory.
        """
        with self._lock:
            self._require_open()
            try:
                fresh = self._replay(recover=False, full=True)
            except OSError as exc:
                raise StorageError(f"could not read block store {self.directory}: {exc}") from exc
            if fresh.locations != self._index.locations or fresh.tip_hash != self._index.tip_hash:
                raise StorageError("the block files changed since the store was opened")

    # -- closing -------------------------------------------------------------

    def close(self) -> None:
        """Release the files and the lock.  Safe to call more than once."""
        with self._lock:
            self._closed = True
            append_fd, self._append_fd = self._append_fd, None
            lock_fd, self._lock_fd = self._lock_fd, None
            for fd in (append_fd, lock_fd):  # closing the lock file releases the lock
                if fd is not None:
                    try:
                        os.close(fd)
                    except OSError:
                        pass

    def __enter__(self) -> "BlockStore":
        self._require_open()
        return self

    def __exit__(
        self,
        exc_type: Optional[type[BaseException]],
        exc: Optional[BaseException],
        traceback: Optional[TracebackType],
    ) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass
