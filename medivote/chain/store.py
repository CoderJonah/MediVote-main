"""The append-only block store: final blocks on disk, each with its commit.

Only final blocks get in: ``append`` runs ``check_block`` against the current
tip and requires a valid commit for exactly that block before it writes a
byte.  Nothing is ever rewritten or deleted.

On disk, inside the store directory::

    LOCK                 held with flock() while a process has the store open
    store.json           format version, chain id and genesis hash
    HIGHWATER            the height mark: how many blocks were stored, and the last one's hash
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

The height mark.  After a record is durable, ``append`` writes the new height
and block hash into ``HIGHWATER`` and fsyncs that too.  The file holds two
copies ("slots") a page apart, each with its own check; height ``h`` goes to
slot ``h % 2``, so a write that is torn by a crash can only spoil the older
copy.  The mark is therefore never ahead of what was durably stored, and at
most one block behind.  On open the log must contain at least as many blocks
as the mark says, and the block the mark names at that height.  If it does
not, committed blocks were lost (a file truncated at a record boundary, a
missing last segment, a final record that lost a sector, a restore from an
older copy) and the store refuses to open instead of presenting a shorter
chain.  Someone who has decided to accept the loss deletes ``HIGHWATER``; a
store without the file (one written before the mark existed) is accepted as
it is and gets a mark.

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
* Nothing is truncated if that would leave fewer blocks than the height mark
  says were stored: an append that never completed is always *above* the
  mark, so a damaged record at or below it is damage to a committed block.
* More bytes than one append can write (a record of the largest payload this
  chain allows) are never an interrupted append, whatever they look like.
* Everything else (a bad checksum or header anywhere, a record that does not
  decode, a block or commit that does not verify, a missing segment) raises
  ``StorageError``.  The store never repairs or drops committed data, and it
  modifies a file only after every check has passed.

What the mark cannot do: it lives in the same directory as the blocks, so it
protects against accidents (crashes, lost files, partial copies, bit rot), not
against someone who can write there and rewrites blocks and mark together.
Detecting that needs a witness outside the directory: the validator's signing
record, peers, or a backup.  ``recovered_bytes`` still deserves a look after
every open.

Files and paths.  The directory may be a symbolic link; it is resolved once,
when the store is opened, and a relative path keeps meaning the same place if
the process changes its working directory.  Inside the directory the store
only uses regular files and never follows a symbolic link: a link planted as
``LOCK``, ``HIGHWATER`` or a segment is refused, so the store cannot be made
to lock, read or append to a file somewhere else.  The lock is advisory
(``flock``): it keeps a second MediVote process out, and ``append`` checks on
every call that ``LOCK`` is still the file it locked, because a lock on a file
that was deleted and created again protects nothing.

Memory: a segment is read one record at a time, so opening a store needs
memory for one record (bounded by the chain's ``max_block_bytes``) and for the
index (a few dozen bytes per block and per transaction), not for a segment.

``verify="full"`` re-runs ``check_block`` and commit verification for every
block on open.  ``verify="fast"`` checks the checksums and every hash link
(heights, ``prev_hash``, ``tx_root``, ``last_commit_hash``, that each last
commit and each commit names the right block) but no signatures.  Every read
re-checks the record against the checksum it had when the store verified it,
so a block or commit changed behind an open store is reported, not returned.

Read-only.  ``BlockStore(directory, genesis, read_only=True)`` is for looking
at a store without changing it: it creates nothing (a directory that is not a
store is refused, not initialised), writes nothing, truncates nothing and takes
no lock, so it can inspect a store a running node has open and never keeps a
node from starting.  It verifies exactly like a normal open.  An incomplete
final record is left where it is and its size reported in
``incomplete_tail_bytes`` (``recovered_bytes`` stays 0); a missing ``HIGHWATER``
is not written (``mark_height`` is then ``None``).  Files are opened with
``O_NOATIME`` where the system allows it (the caller owns them), so not even
access times move.  ``append`` raises ``StorageError``.  Without the lock, a
node may append while the store is being read: the read-only store keeps the
view it verified on open, a record the node was in the middle of writing shows
as an incomplete tail, and ``verify_all`` checks that this view is still the
beginning of what is on disk.

Not covered: an fsync that reports success for data the device then loses,
and (as on any POSIX system) data an fsync failed for that still sits in the
page cache when the store is reopened.
"""

from __future__ import annotations

import errno
import fcntl
import os
import re
import stat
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

MARK_MAGIC = b"\xffMVH"
MARK_SLOT_BYTES = 64
MARK_SLOT_SPACING = 4096
MARK_FILE_BYTES = 2 * MARK_SLOT_SPACING

_LOCK_NAME = "LOCK"
_META_NAME = "store.json"
_MARK_NAME = "HIGHWATER"
_SEGMENT_RE = re.compile(r"blocks-([0-9]{6})\.seg")
_MAX_SEGMENTS = 999_999
_TAG_HEADER = "medivote/store/header"
_TAG_RECORD = "medivote/store/record"
_TAG_MARK = "medivote/store/mark"
_READ_CHUNK = 1 << 24
_O_NOATIME: int = getattr(os, "O_NOATIME", 0)
_READ_ONLY = "the block store was opened read-only"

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


def _has_unwritten_chunk(data: bytes, start: int, end: int, base: int = 0) -> bool:
    """True iff some sector-aligned chunk of ``data[start:end]`` is entirely zero.

    ``base`` is the position in the file of ``data[0]``: sectors are counted from
    the beginning of the file, not of the buffer.
    """
    position = start
    while position < end:
        boundary = min(end, ((base + position) // SECTOR_BYTES + 1) * SECTOR_BYTES - base)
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


def _is_torn_tail(data: bytes, offset: int, max_payload: int, base: int = 0) -> bool:
    """Decide whether ``data[offset:]`` is an append that never completed (see module docstring).

    ``data`` must reach to the end of the file; ``base`` is the file position of ``data[0]``.
    """
    status, length = _parse_record(data, offset, max_payload)
    end = len(data)
    if status in (_SHORT_HEADER, _SHORT_PAYLOAD):
        torn = True
    elif status == _BAD_CHECKSUM:
        torn = offset + HEADER_BYTES + length == end and _has_unwritten_chunk(data, offset, end, base)
    elif status == _BAD_HEADER:
        torn = _has_unwritten_chunk(data, offset, end, base)
    else:
        torn = False
    return torn and not _complete_record_after(data, offset + 1, max_payload)


def _pread(fd: int, length: int, offset: int) -> bytes:
    """Up to ``length`` bytes at ``offset``; shorter only at the end of the file."""
    chunks = []
    while length > 0:
        chunk = os.pread(fd, min(length, _READ_CHUNK), offset)
        if not chunk:
            break
        chunks.append(chunk)
        offset += len(chunk)
        length -= len(chunk)
    return b"".join(chunks)


def _read_record(fd: int, offset: int, max_payload: int) -> tuple[str, bytes, bytes]:
    """Read the one record at ``offset``: ``(status, payload, checksum)``.

    Reads the 48-byte header first and the payload only if the header is sound,
    so never more than one record (at most ``max_payload`` bytes) is in memory.
    """
    head = _pread(fd, HEADER_BYTES, offset)
    status, length = _parse_record(head, 0, max_payload)
    if status != _SHORT_PAYLOAD:  # with only the header in hand, a sound header reads as "payload missing"
        return status, b"", b""
    payload = _pread(fd, length, offset + HEADER_BYTES)
    if len(payload) < length:
        return _SHORT_PAYLOAD, b"", b""
    checksum = head[16:HEADER_BYTES]
    if checksum != tagged_hash(_TAG_RECORD, payload):
        return _BAD_CHECKSUM, b"", b""
    return _OK, payload, checksum


def _open_quietly(path: str, flags: int, mode: int = 0o644) -> int:
    """``os.open`` that does not move the file's access time, where the system lets it.

    ``O_NOATIME`` is for the file's owner (and root); anyone else gets
    ``EPERM`` and the file is then opened in the ordinary way.
    """
    if _O_NOATIME:
        try:
            return os.open(path, flags | _O_NOATIME, mode)
        except PermissionError:
            pass
    return os.open(path, flags, mode)


def _open_regular(path: str, flags: int, mode: int = 0o644, *, quiet: bool = False) -> int:
    """``os.open`` for a file inside the store: a regular file, reached without following a link.

    ``O_NONBLOCK`` only matters for what is refused anyway: opening a FIFO must not hang.
    ``quiet`` (read-only stores) asks that reading does not update the access time.
    """
    try:
        fd = (_open_quietly if quiet else os.open)(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, mode)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise OSError(errno.ELOOP, "is a symbolic link; the store only uses regular files", path) from exc
        raise
    try:
        regular = stat.S_ISREG(os.fstat(fd).st_mode)
    except BaseException:
        os.close(fd)
        raise
    if not regular:
        os.close(fd)
        raise OSError(errno.EINVAL, "is not a regular file", path)
    return fd


# -- the height mark ----------------------------------------------------------


def _mark_slot(height: int, block_hash: bytes) -> bytes:
    """One copy of the height mark: magic, height, block hash, check."""
    body = MARK_MAGIC + height.to_bytes(8, "big") + block_hash
    return body + tagged_hash(_TAG_MARK, body)[: MARK_SLOT_BYTES - len(body)]


def _mark_file(height: int, block_hash: bytes) -> bytes:
    """A whole mark file holding only this mark."""
    content = bytearray(MARK_FILE_BYTES)
    start = (height % 2) * MARK_SLOT_SPACING
    content[start : start + MARK_SLOT_BYTES] = _mark_slot(height, block_hash)
    return bytes(content)


def _parse_mark(data: bytes) -> Optional[tuple[int, bytes]]:
    """The valid mark with the greatest height in the bytes of a mark file, or ``None``."""
    best: Optional[tuple[int, bytes]] = None
    for start in (0, MARK_SLOT_SPACING):
        raw = data[start : start + MARK_SLOT_BYTES]
        if len(raw) != MARK_SLOT_BYTES:
            continue
        height, block_hash = int.from_bytes(raw[4:12], "big"), raw[12 : 12 + HASH_BYTES]
        if raw != _mark_slot(height, block_hash):
            continue
        if best is None or height > best[0]:
            best = (height, block_hash)
    return best


class _Index:
    """What the store knows in memory about the records on disk."""

    def __init__(self, genesis: Genesis) -> None:
        # height - 1 -> (segment, offset, payload length, payload checksum)
        self.locations: list[tuple[int, int, int, bytes]] = []
        self.by_hash: dict[bytes, int] = {}
        self.txs: dict[bytes, tuple[int, int]] = {}
        self.tip_hash = genesis.hash()
        self.tip_time_ms = genesis.genesis_time_ms
        self.segment = 0  # number of the last segment file; 0 when there is none
        self.segment_size = 0
        # (segment, offset, bytes) of an interrupted append found at the end of the log, if any
        self.torn: Optional[tuple[int, int, int]] = None

    @property
    def height(self) -> int:
        return len(self.locations)

    def add(self, block: Block, segment: int, offset: int, length: int, checksum: bytes) -> None:
        height = block.header.height
        self.locations.append((segment, offset, length, checksum))
        self.by_hash[block.hash()] = height
        for position, tx in enumerate(block.txs):
            self.txs.setdefault(tx.tx_id, (height, position))  # the earliest occurrence wins
        self.tip_hash = block.hash()
        self.tip_time_ms = block.header.time_ms


class BlockStore:
    """An append-only store of final blocks.  Safe to share between threads of one process.

    ``read_only=True`` opens an existing store without creating, writing,
    truncating or locking anything (see "Read-only" in the module docstring).
    """

    def __init__(
        self,
        directory: Union[str, "os.PathLike[str]"],
        genesis: Genesis,
        *,
        verify: str = "full",
        segment_bytes: int = DEFAULT_SEGMENT_BYTES,
        read_only: bool = False,
    ) -> None:
        if not isinstance(read_only, bool):
            raise TypeError("read_only must be a bool")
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
        #: True iff the store was opened with ``read_only=True``: it never writes and holds no lock.
        self.read_only = read_only
        #: Read-only stores: the size of an incomplete final record that was found and left alone.
        self.incomplete_tail_bytes = 0
        #: Read-only stores: the height in ``HIGHWATER`` when the store was opened; ``None`` without the file.
        self.mark_height: Optional[int] = None
        self._root = os.path.abspath(self.directory)  # replaced by the resolved path once it exists
        self._segment_bytes = segment_bytes
        self._max_payload = genesis.params.max_block_bytes + BLOCK_OVERHEAD_BYTES
        self._lock = threading.RLock()
        self._lock_fd: Optional[int] = None
        self._append_fd: Optional[int] = None
        self._mark_fd: Optional[int] = None
        self._closed = False
        self._failed: Optional[str] = None
        self._index = _Index(genesis)
        try:
            self._open(full=verify == "full")
        except BaseException:
            self.close()
            raise

    # -- opening -------------------------------------------------------------

    def _open_read_only(self, *, full: bool) -> None:
        """Open for reading: verify like :meth:`_open`, write nothing, create nothing, lock nothing."""
        try:
            if not os.path.isdir(self.directory):
                raise StorageError(f"there is no block store directory {self.directory}")
            self._root = os.path.realpath(self.directory)
            # The mark is read before the blocks: if a node is appending meanwhile, the blocks
            # read afterwards are at least the ones the mark names.
            mark = self._load_mark()
            self._check_meta(stored=0 if mark is None else mark[0])
            index = self._replay(recover=True, full=full, floor=0 if mark is None else mark[0])
            self._check_mark(index, mark)
            if index.torn is not None:
                self.incomplete_tail_bytes = index.torn[2]  # reported, never removed
            self.mark_height = None if mark is None else mark[0]
            self._index = index
        except OSError as exc:
            raise StorageError(f"could not open block store {self.directory}: {exc}") from exc

    def _open(self, *, full: bool) -> None:
        if self.read_only:
            self._open_read_only(full=full)
            return
        try:
            if not os.path.isdir(self.directory):
                os.makedirs(self.directory, exist_ok=True)
                fsync_directory(os.path.dirname(os.path.abspath(self.directory)))
            # Resolve the directory once: a symbolic link that is re-pointed, or a change of
            # working directory, must not move a store that is open.
            self._root = os.path.realpath(self.directory)
            self._lock_fd = _open_regular(self._path(_LOCK_NAME), os.O_RDWR | os.O_CREAT)
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise StorageError(f"block store {self.directory} is already open elsewhere") from exc
            if not self._lock_is_ours():
                raise StorageError(
                    f"the lock file of block store {self.directory} was replaced while it was being opened"
                )
            mark = self._load_mark()
            self._check_meta(stored=0 if mark is None else mark[0])
            index = self._replay(recover=True, full=full, floor=0 if mark is None else mark[0])
            self._check_mark(index, mark)
            # Every check has passed: only now is anything on disk changed.
            if index.torn is not None:
                number, offset, removed = index.torn
                self._truncate(number, offset)
                self.recovered_bytes += removed
                index.torn = None
            self._index = index
            self._open_mark(mark)
            if index.segment:
                self._append_fd = _open_regular(self._segment_path(index.segment), os.O_WRONLY | os.O_APPEND)
        except OSError as exc:
            raise StorageError(f"could not open block store {self.directory}: {exc}") from exc

    def _path(self, name: str) -> str:
        return os.path.join(self._root, name)

    def _read_small(self, path: str, max_bytes: int) -> bytes:
        """A whole small file of the store.  A read-only store does not touch its access time."""
        if not self.read_only:
            return read_file_bounded(path, max_bytes, regular_file=True)
        try:
            fd = _open_regular(path, os.O_RDONLY, quiet=True)
            try:
                data = _pread(fd, max_bytes + 1, 0)
            finally:
                os.close(fd)
        except OSError as exc:
            raise StorageError(f"could not read {path}: {exc}") from exc
        if len(data) > max_bytes:
            raise StorageError(f"{path} is larger than {max_bytes} bytes")
        return data

    def _names(self) -> list[str]:
        """The names in the store directory.  A read-only store does not touch its access time."""
        if not self.read_only:
            return os.listdir(self._root)
        fd = _open_quietly(self._root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            return os.listdir(fd)
        finally:
            os.close(fd)

    def _lock_is_ours(self) -> bool:
        """True iff the name ``LOCK`` still refers to the file this store holds locked."""
        if self._lock_fd is None:
            return False
        try:
            return os.path.samestat(os.fstat(self._lock_fd), os.lstat(self._path(_LOCK_NAME)))
        except OSError:
            return False

    def _check_meta(self, stored: int = 0) -> None:
        """Check ``store.json``; create it for a new store.  ``stored`` is the height the mark gives."""
        path = self._path(_META_NAME)
        expected = {
            "chain_id": self.genesis.chain_id,
            "format": FORMAT_VERSION,
            "genesis_hash": to_hex(self.genesis.hash()),
        }
        if not os.path.lexists(path):
            if self._segment_numbers():
                raise StorageError(f"block store {self.directory} has block files but no {_META_NAME}")
            if self.read_only and not stored:
                raise StorageError(f"{self.directory} is not a block store: it has no {_META_NAME}")
            if stored:
                # Not a new store: blocks were stored here and every other file is gone.
                raise StorageError(
                    f"block store {self.directory} has lost committed blocks: {stored} were stored, "
                    f"and neither {_META_NAME} nor a block file is left.  Restore them; delete "
                    f"{_MARK_NAME} only to accept the loss"
                )
            write_file_atomic(path, canonical_bytes(expected))
            return
        try:
            found = canonical_loads(self._read_small(path, 4096))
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

    # -- the height mark -------------------------------------------------------

    def _load_mark(self) -> Optional[tuple[int, bytes]]:
        """The mark on disk as ``(height, block hash)``; ``None`` if the store has no mark file."""
        path = self._path(_MARK_NAME)
        if not os.path.lexists(path):
            return None
        mark = _parse_mark(self._read_small(path, MARK_FILE_BYTES))
        if mark is None:
            raise StorageError(
                f"{path} is damaged: it holds no valid height mark.  If the block files are known "
                "to be complete, delete it and open the store again"
            )
        return mark

    def _check_mark(self, index: _Index, mark: Optional[tuple[int, bytes]]) -> None:
        """Raise ``StorageError`` unless the log holds everything the mark says was stored."""
        if mark is None:
            return
        height, block_hash = mark
        if index.height < height:
            raise StorageError(
                f"block store {self.directory} has lost committed blocks: {height} were stored, "
                f"the block files hold {index.height}.  Restore the missing blocks; delete "
                f"{_MARK_NAME} only to accept the loss"
            )
        if height == 0:
            matches = block_hash == self.genesis.hash()
        else:
            matches = index.by_hash.get(block_hash) == height
        if not matches:
            raise StorageError(
                f"block store {self.directory}: block {height} is not the block that was stored "
                f"at that height according to {_MARK_NAME}"
            )

    def _open_mark(self, mark: Optional[tuple[int, bytes]]) -> None:
        """Create the mark file if there is none, open it, and bring it up to the log."""
        index = self._index
        path = self._path(_MARK_NAME)
        if mark is None:
            write_file_atomic(path, _mark_file(index.height, index.tip_hash))
        self._mark_fd = _open_regular(path, os.O_RDWR)
        if mark is not None and index.height > mark[0]:
            self._write_mark(index.height, index.tip_hash)  # a crash came between a record and its mark

    def _write_mark(self, height: int, block_hash: bytes) -> None:
        """Durably record that ``height`` blocks are stored.  Only call once the record is durable."""
        if self._mark_fd is None:
            raise OSError("the height mark is not open")
        view = memoryview(_mark_slot(height, block_hash))
        offset = (height % 2) * MARK_SLOT_SPACING
        while view:
            written = os.pwrite(self._mark_fd, view, offset)
            view = view[written:]
            offset += written
        os.fsync(self._mark_fd)

    # -- segments --------------------------------------------------------------

    def _segment_path(self, number: int) -> str:
        return self._path(f"blocks-{number:06d}.seg")

    def _segment_numbers(self) -> list[int]:
        numbers = []
        for name in self._names():
            match = _SEGMENT_RE.fullmatch(name)
            if match:
                numbers.append(int(match.group(1)))
        numbers.sort()
        if numbers != list(range(1, len(numbers) + 1)):
            raise StorageError(f"block store {self.directory} is missing a segment file (found {numbers})")
        return numbers

    def _tail_is_torn(self, fd: int, offset: int, size: int) -> bool:
        """True iff the bytes from ``offset`` to the end of the file are an append that never completed."""
        remaining = size - offset
        if remaining > HEADER_BYTES + self._max_payload:
            return False  # more than any one append writes
        tail = _pread(fd, remaining, offset)
        return len(tail) == remaining and _is_torn_tail(tail, 0, self._max_payload, offset)

    def _replay(self, *, recover: bool, full: bool, floor: int = 0) -> _Index:
        """Read every record from disk into a fresh index, verifying as it goes.

        Nothing on disk is changed.  With ``recover``, an interrupted append at
        the end of the log is left out of the index and reported in
        ``index.torn`` for the caller to truncate; it is an error if that would
        leave fewer than ``floor`` blocks.
        """
        index = _Index(self.genesis)
        numbers = self._segment_numbers()
        for number in numbers:
            path = self._segment_path(number)
            name = os.path.basename(path)
            try:
                fd = _open_regular(path, os.O_RDONLY, quiet=self.read_only)
            except OSError as exc:
                raise StorageError(f"could not read {path}: {exc}") from exc
            try:
                size = os.fstat(fd).st_size
                offset = 0
                while offset < size:
                    where = f"{name}: at offset {offset}"
                    status, payload, checksum = _read_record(fd, offset, self._max_payload)
                    if status != _OK:
                        if recover and number == numbers[-1] and self._tail_is_torn(fd, offset, size):
                            if index.height < floor:
                                raise StorageError(
                                    f"{where} {status}, and this is block {index.height + 1} of the {floor} "
                                    f"that were stored: a committed block is damaged.  Restore it; delete "
                                    f"{_MARK_NAME} only to accept the loss"
                                )
                            index.torn = (number, offset, size - offset)
                            break
                        raise StorageError(f"{where} {status}")
                    block, commit = self._decode_payload(payload, where)
                    try:
                        self._check_next(index, block, commit, full=full)
                    except ChainError as exc:
                        raise StorageError(f"{where} the stored block fails verification: {exc}") from exc
                    index.add(block, number, offset, len(payload), checksum)
                    offset += HEADER_BYTES + len(payload)
            except OSError as exc:
                raise StorageError(f"could not read {path}: {exc}") from exc
            finally:
                os.close(fd)
            index.segment = number
            index.segment_size = offset
        return index

    def _truncate(self, number: int, size: int) -> None:
        fd = _open_regular(self._segment_path(number), os.O_WRONLY)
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
        last = block.last_commit
        if height == 1:
            if last is not None:
                raise ChainError("block 1 cannot carry a last commit")
        elif last is None or last.height != height - 1 or last.block_hash != index.tip_hash:
            raise ChainError("last commit is not for the previous block")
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

        When it returns, the record and then the height mark have been written
        and fsynced.  After a ``StorageError`` the block may or may not be on
        disk (for instance when only the mark could not be written); reopening
        the store decides from the files.
        """
        with self._lock:
            self._require_open()
            if self.read_only:
                raise StorageError(f"{_READ_ONLY}: nothing can be appended")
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
                # A lock on a file that is no longer the one named LOCK keeps nobody out.
                if not self._lock_is_ours():
                    raise OSError("the lock file was removed or replaced; another process may be writing")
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
                # The record is durable; only now may the mark say so.
                self._write_mark(block.header.height, block.hash())
            except OSError as exc:
                self._failed = str(exc)
                raise StorageError(f"could not store block {block.header.height}: {exc}") from exc
            index.add(block, index.segment, index.segment_size, len(payload), record[16:HEADER_BYTES])
            index.segment_size += len(record)

    def _start_segment(self) -> None:
        number = self._index.segment + 1
        if number > _MAX_SEGMENTS:
            raise OSError("too many segment files")
        # O_EXCL never follows a symbolic link and never opens a file that is already there.
        fd = os.open(self._segment_path(number), os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_EXCL, 0o644)
        try:
            fsync_directory(self._root)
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
            segment, offset, length, expected = self._index.locations[height - 1]
            path = self._segment_path(segment)
            try:
                fd = _open_regular(path, os.O_RDONLY, quiet=self.read_only)
                try:
                    status, payload, checksum = _read_record(fd, offset, self._max_payload)
                finally:
                    os.close(fd)
            except OSError as exc:
                raise StorageError(f"could not read {path}: {exc}") from exc
            where = f"{os.path.basename(path)}: at offset {offset}"
            if status != _OK or len(payload) != length:
                raise StorageError(f"{where} {status if status != _OK else _BAD_LENGTH}")
            block, commit = self._decode_payload(payload, where)
            if block.header.height != height or self._index.by_hash.get(block.hash()) != height:
                raise StorageError(f"{where} the record is not block {height}")
            if checksum != expected:
                # Same block, other bytes: the commit stored with it was exchanged.
                raise StorageError(f"{where} the record of block {height} changed since the store verified it")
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
        verification or differs from what this store has in memory (the height
        mark included).
        """
        with self._lock:
            self._require_open()
            if self.read_only:
                self._verify_all_read_only()
                return
            try:
                fresh = self._replay(recover=False, full=True)
                mark = self._load_mark()
            except OSError as exc:
                raise StorageError(f"could not read block store {self.directory}: {exc}") from exc
            if fresh.locations != self._index.locations or fresh.tip_hash != self._index.tip_hash:
                raise StorageError("the block files changed since the store was opened")
            if mark != (self._index.height, self._index.tip_hash):
                raise StorageError(f"{_MARK_NAME} does not match the blocks this store has stored")

    def _verify_all_read_only(self) -> None:
        """``verify_all`` for a read-only store, which may be read while a node appends to it.

        An incomplete final record is tolerated exactly as it was on open (it
        was not removed), and blocks appended since the store was opened are
        verified too but do not become part of this store's view: what this
        store handed out must still be on disk, unchanged, as the beginning
        of the chain that is there now.
        """
        known = self._index
        try:
            mark = self._load_mark()  # before the blocks, as on open
            fresh = self._replay(recover=True, full=True, floor=0 if mark is None else mark[0])
        except OSError as exc:
            raise StorageError(f"could not read block store {self.directory}: {exc}") from exc
        if fresh.locations[: known.height] != known.locations or fresh.height < known.height:
            raise StorageError("the block files changed since the store was opened")
        if fresh.height == known.height and fresh.tip_hash != known.tip_hash:
            raise StorageError("the block files changed since the store was opened")
        if mark is None:
            if self.mark_height is not None:
                raise StorageError(f"{_MARK_NAME} disappeared since the store was opened")
            return
        if mark[0] < (self.mark_height or 0):
            raise StorageError(f"{_MARK_NAME} went backwards since the store was opened")
        self._check_mark(fresh, mark)

    # -- closing -------------------------------------------------------------

    def close(self) -> None:
        """Release the files and the lock.  Safe to call more than once."""
        with self._lock:
            self._closed = True
            append_fd, self._append_fd = self._append_fd, None
            mark_fd, self._mark_fd = self._mark_fd, None
            lock_fd, self._lock_fd = self._lock_fd, None
            for fd in (append_fd, mark_fd, lock_fd):  # closing the lock file releases the lock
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
