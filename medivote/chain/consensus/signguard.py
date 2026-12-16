"""Double-sign protection that survives a restart.

A validator that signs two different messages for the same height, round and
step can help fork the chain, and after a crash it no longer remembers what it
signed.  :class:`SignGuard` therefore records the last signed
``(height, round, step, digest)`` in a file and is asked *before* every
signature is released:

* a request **later** than the record (by height, then round, then step in the
  order propose < prevote < precommit) is written to disk with an atomic
  replace and ``fsync`` first, and only then allowed;
* a request **equal** to the record is allowed only for the identical digest
  (re-signing the same message is harmless);
* a request **earlier** than the record is refused, because the guard keeps
  only the last record and cannot know what was signed there.

The file is trusted to be the validator's own.  A file that cannot be read or
decoded makes the guard refuse to load, rather than silently forgetting what
was signed.  A missing file means "nothing signed yet" only where nothing says
otherwise: see "A guard file that is missing" below.

``SignGuard(None)`` keeps the record in memory only: it protects one process
lifetime and nothing more.

One guard file, one signer
--------------------------
Two signers that share a guard file but each trust their own memory of it can
sign the same slot twice.  A guard with a file therefore

* holds an exclusive lock (``flock`` on ``<file>.lock``, where the platform
  has it) for as long as it is open, so a second *process* cannot open the
  same guard: it raises :class:`StorageError`.  The lock is on a separate file
  because the record itself is replaced by rename.  Guards opened on one file
  inside one process share the lock; a process created by ``fork`` does not
  inherit the right to sign (every call then raises :class:`StorageError`);
* reads the record from the file again before every decision, and decides
  against the later of what it finds and what it remembers.  Several guard
  objects on one file (in one process) therefore act as one guard, and a
  file that was put back to an older state behind a running guard does not
  make the guard forget;
* reads the file without following a symbolic link and refuses anything that
  is not a regular file.

:meth:`SignGuard.close` releases the lock (so does garbage collection); a
closed guard authorizes nothing.

A guard file that is missing, or older than the log
---------------------------------------------------
A guard without its record would sign anything.  Three things keep a lost or
stale record from reading as a fresh start:

* **The guard has signed before.**  Once a record has been written, the lock
  file says so (it holds the word ``signed``).  A guard whose record file is
  gone while its lock file says that raises :class:`StorageError` when it is
  opened.  The operator must put the record back, or say through which height
  the validator may have signed with a restore marker in the guard's
  directory (next section); deleting the lock file by hand declares a fresh
  start and removes the protection.
* **The node has blocks or a log.**  The guard cannot see those, so the node
  tells it: :meth:`SignGuard.note_chain_height` with the height of its own
  block store.  A guard with a file path and no record then signs nothing at
  that height plus one or below (the validator signs at a height only after
  the block before it is in its store, so that is the highest it can have
  signed at), and signs again from the height after, once the rest of the
  network has finalised a block without it.  (A validator that is new on a
  chain that already has blocks looks the same and waits one height too.)
  A restore marker with a ``signed_through`` height is the operator's own
  word and takes the place of this rule.
* **The log knows more than the guard.**  A write-ahead log holds every
  signature that was released.  ``wal.reconcile_sign_guard`` raises the guard
  to the last signature in the log (:meth:`SignGuard.raise_to`); it never
  lowers it, and a log and a guard that hold different signatures for one
  slot raise :class:`StorageError`.

After a restore from backup
---------------------------
A guard file that comes out of a backup is as old as the backup.  It does not
know what the validator signed between the backup and the loss, and neither
does anything else on the restored disk: a validator started from it could
sign a second, different message for a slot it has signed already.  Only the
operator can say how far the validator may have got, so the guard refuses
until the operator has said it:

``medivote.backup.chain.restore_node`` writes a **restore marker**
(:data:`RESTORE_MARKER_FILE`, a :class:`RestoreMarker`) into the root of the
restored data directory.  When a guard is opened it looks for a marker in its
own directory and in every directory above it, and

* while a marker has no ``signed_through`` height, the guard authorizes
  **nothing**;
* with ``signed_through = F`` the guard authorizes nothing at height ``F`` or
  below, whatever its own record says.  From ``F + 1`` on it works as usual.
  Until then the node follows the chain without signing.

``F`` must be at least the highest height the validator can have signed at
before it was lost.  A validator signs at height ``h`` only after block
``h - 1`` is final, so ``F = T + 1`` is safe, where ``T`` is the height the
*network* has reached at any time after the validator stopped (ask the other
validators; never use the height of the restored copy).  The operator sets it
with ``medivote.backup.chain.allow_signing_after_restore`` (or gives it to
``restore_node``) and restarts the node: markers are read when the guard is
opened.  A marker that cannot be read or decoded makes the guard refuse to
load.  The marker is never removed by this code and is harmless once the chain
has passed ``F``; deleting it by hand removes the protection.

The guard finds the marker only if the guard file lies in or below the
restored directory.  If the guard directory is somewhere else and was lost as
well, write the marker into it (:func:`write_restore_marker`) before the
validator is started.  A guard file that survived the loss in a directory that
was not restored is current and needs no marker.
"""

from __future__ import annotations

import collections
import errno
import os
import stat
import threading
from dataclasses import dataclass
from typing import Any, Optional, Union

from ...codec import MAX_SAFE_INT, canonical_bytes, canonical_loads, from_hex, to_hex
from ...errors import EncodingError, StorageError
from .messages import MAX_ROUND, STEPS

try:  # POSIX only; without it the guard is simply not locked
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

DIGEST_BYTES = 32
RESTORE_MARKER_FILE = "restore-marker.json"
RESTORE_MARKER_KIND = "medivote-restore-marker"
LOCK_SUFFIX = ".lock"
SIGNED_FLAG = b"signed\n"  # content of the lock file once a record has been written
_VERSION = 1
_MARKER_VERSION = 1
_MAX_FILE_BYTES = 4096
_STEP_ORDER = {step: index for index, step in enumerate(STEPS)}
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)


@dataclass(frozen=True)
class SignRecord:
    """The last message a validator signed."""

    height: int
    round: int
    step: str
    digest: bytes

    def position(self) -> tuple[int, int, int]:
        return (self.height, self.round, _STEP_ORDER[self.step])

    def to_obj(self) -> dict[str, Any]:
        return {
            "digest": to_hex(self.digest),
            "height": self.height,
            "round": self.round,
            "step": self.step,
            "version": _VERSION,
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "SignRecord":
        if not isinstance(obj, dict) or set(obj) != {"digest", "height", "round", "step", "version"}:
            raise StorageError("malformed sign guard record")
        if isinstance(obj["version"], bool) or obj["version"] != _VERSION:
            raise StorageError("unsupported sign guard record version")
        try:
            digest = from_hex(obj["digest"], DIGEST_BYTES)
        except EncodingError as exc:
            raise StorageError("malformed sign guard digest") from exc
        if not _valid_position(obj["height"], obj["round"], obj["step"]):
            raise StorageError("malformed sign guard record")
        return cls(height=obj["height"], round=obj["round"], step=obj["step"], digest=digest)


def _valid_position(height: object, round_: object, step: object) -> bool:
    return (
        isinstance(height, int)
        and not isinstance(height, bool)
        and 0 <= height <= MAX_SAFE_INT
        and isinstance(round_, int)
        and not isinstance(round_, bool)
        and 0 <= round_ <= MAX_ROUND
        and isinstance(step, str)
        and step in _STEP_ORDER
    )


def _is_height(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_SAFE_INT


# -- small files ---------------------------------------------------------------


def _read_small_file(path: str, what: str) -> Optional[bytes]:
    """The first ``_MAX_FILE_BYTES + 1`` bytes of the regular file at ``path``, or ``None`` if
    there is no such file.  A symbolic link, a directory or a special file raises."""
    try:
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_CLOEXEC | _O_NONBLOCK)
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError as exc:
        raise StorageError(f"{what} cannot be read") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise StorageError(f"{what} is not a regular file")
        chunks: list[bytes] = []
        wanted = _MAX_FILE_BYTES + 1
        while wanted > 0:
            chunk = os.read(fd, wanted)
            if not chunk:
                break
            chunks.append(chunk)
            wanted -= len(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise StorageError(f"{what} cannot be read") from exc
    finally:
        os.close(fd)


def _write_small_file(path: str, data: bytes) -> None:
    """Replace ``path`` by ``data`` so that after a crash either the old or the new content is read.
    Raises ``OSError``."""
    directory = os.path.dirname(os.path.abspath(path))
    temporary = path + ".tmp"
    try:
        # O_NOFOLLOW: a symbolic link planted at the temporary name must not make us
        # overwrite the file it points to (and then become that link ourselves).
        # O_NONBLOCK and the check below: a FIFO planted there must neither make us wait for
        # a reader for ever nor end up, renamed, as the record.
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _O_NOFOLLOW | _O_NONBLOCK, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError(errno.EINVAL, "the temporary file is not a regular file")
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view) :]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temporary, path)
        dir_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


# -- the restore marker --------------------------------------------------------


@dataclass(frozen=True)
class RestoreMarker:
    """Says that the directory it lies in was restored from a backup.

    ``restored_height`` is the height of the chain in the backup.
    ``signed_through`` is the highest height the validator may have signed at
    before it was lost: no guard below the marker signs at that height or
    under it.  ``None`` means that nobody has said yet, and nothing is signed
    at all.  It can never be below ``restored_height + 1``: the validator that
    made the backup was already working on that height.
    """

    restored_height: int
    signed_through: Optional[int] = None

    def __post_init__(self) -> None:
        if not _is_height(self.restored_height):
            raise StorageError("restore marker: restored_height must be a height")
        if self.signed_through is not None:
            if not _is_height(self.signed_through) or self.signed_through <= self.restored_height:
                raise StorageError(
                    "restore marker: signed_through must be a height above the restored height"
                )

    def to_obj(self) -> dict[str, Any]:
        return {
            "kind": RESTORE_MARKER_KIND,
            "restored_height": self.restored_height,
            "signed_through": self.signed_through,
            "version": _MARKER_VERSION,
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "RestoreMarker":
        if not isinstance(obj, dict) or set(obj) != {"kind", "restored_height", "signed_through", "version"}:
            raise StorageError("malformed restore marker")
        if obj["kind"] != RESTORE_MARKER_KIND:
            raise StorageError("malformed restore marker")
        if isinstance(obj["version"], bool) or obj["version"] != _MARKER_VERSION:
            raise StorageError("unsupported restore marker version")
        return cls(restored_height=obj["restored_height"], signed_through=obj["signed_through"])


def _marker_path(directory: Union[str, "os.PathLike[str]"]) -> str:
    return os.path.join(os.fspath(directory), RESTORE_MARKER_FILE)


def read_restore_marker(directory: Union[str, "os.PathLike[str]"]) -> Optional[RestoreMarker]:
    """The restore marker in ``directory`` itself (not above it), or ``None`` if it has none.

    Raises :class:`StorageError` if there is one that cannot be read or decoded:
    a damaged marker must not read as "never restored".
    """
    path = _marker_path(directory)
    data = _read_small_file(path, f"the restore marker {path!r}")
    if data is None:
        return None
    try:
        return RestoreMarker.from_obj(canonical_loads(data, _MAX_FILE_BYTES))
    except EncodingError as exc:
        raise StorageError(f"the restore marker {path!r} is corrupt") from exc


def write_restore_marker(directory: Union[str, "os.PathLike[str]"], marker: RestoreMarker) -> None:
    """Put ``marker`` into ``directory``, durably, replacing a marker that is there."""
    if not isinstance(marker, RestoreMarker):
        raise StorageError("not a restore marker")
    path = _marker_path(directory)
    try:
        _write_small_file(path, canonical_bytes(marker.to_obj()))
    except OSError as exc:
        raise StorageError(f"the restore marker {path!r} could not be written") from exc


def _directories_above(path: str) -> list[str]:
    """The directory of ``path`` and every directory above it, as named and as resolved."""
    found: list[str] = []
    for start in (os.path.abspath(path), os.path.realpath(path)):
        directory = os.path.dirname(start)
        while True:
            if directory not in found:
                found.append(directory)
            parent = os.path.dirname(directory)
            if parent == directory:
                break
            directory = parent
    return found


# -- the lock --------------------------------------------------------------------


class _Lock:
    """The lock on one guard file, shared by the guards this process has open on it."""

    def __init__(self, fd: int, key: tuple[int, int]) -> None:
        self.fd = fd
        self.key = key
        self.pid = os.getpid()
        self.refs = 1
        self.mutex = threading.RLock()  # one decision at a time
        self.signed = False  # the lock file is known to hold SIGNED_FLAG

    def says_signed(self) -> bool:
        """Whether the lock file records that a sign record was written.  Raises ``StorageError``."""
        if self.signed:
            return True
        try:
            content = os.pread(self.fd, len(SIGNED_FLAG) + 1, 0)
        except OSError as exc:
            raise StorageError("the sign guard lock file cannot be read") from exc
        if not SIGNED_FLAG.startswith(content):
            raise StorageError("the sign guard lock file holds something unexpected")
        # The beginning of the note is a note that was being written when the process died.
        # The record it follows had not been answered for yet, and is noted again when found.
        self.signed = content == SIGNED_FLAG
        return self.signed

    def mark_signed(self) -> None:
        """Record, durably, that a sign record exists.  Raises ``StorageError``."""
        if self.says_signed():
            return
        try:
            view = memoryview(SIGNED_FLAG)
            offset = 0
            while offset < len(view):
                offset += os.pwrite(self.fd, view[offset:], offset)
            os.fsync(self.fd)
        except OSError as exc:
            raise StorageError("the sign guard lock file could not be written") from exc
        self.signed = True


_LOCKS: dict[tuple[int, int], _Lock] = {}
_LOCKS_MUTEX = threading.Lock()
_INSIDE: set[int] = set()  # the threads entering, inside or leaving the table's critical section
_DEFERRED: "collections.deque[_Lock]" = collections.deque()  # releases that could not run at once


class _Table:
    """The critical section around :data:`_LOCKS`.

    The garbage collector can run between any two instructions, and a guard that was
    never closed is released by its finalizer.  If that happens on a thread that is
    already inside this section, taking the (non-reentrant) mutex again would block the
    thread on itself for ever, and letting the release run in the middle of another
    change to the table would be worse.  So :func:`_release` never enters the section on
    a thread that is in it (or on its way in or out): it queues the lock in
    :data:`_DEFERRED`, and the section drops what is queued when it starts and again
    before it ends.
    """

    def __enter__(self) -> None:
        ident = threading.get_ident()
        _INSIDE.add(ident)  # before the mutex: a finalizer may run in between
        try:
            _LOCKS_MUTEX.acquire()
        except BaseException:
            # Waiting for a lock can be interrupted (Ctrl-C on the main thread).  ``__exit__`` is
            # not called when ``__enter__`` raises: without this the thread would count as inside
            # for good, and every guard it closed afterwards would keep its file locked.
            _INSIDE.discard(ident)
            raise
        try:
            _drop_deferred()
        except BaseException:
            _LOCKS_MUTEX.release()  # never leave the section's mutex held behind an exception
            _INSIDE.discard(ident)
            raise

    def __exit__(self, *exc_info: object) -> None:
        try:
            _drop_deferred()
        finally:
            _LOCKS_MUTEX.release()
            _INSIDE.discard(threading.get_ident())


def _drop(lock: _Lock) -> None:
    """Give up one reference to ``lock``; the last one closes the file.  Inside the section only."""
    if lock.refs <= 0:
        # Released once too often.  The descriptor is closed already and its number may by now
        # belong to another file (another guard's lock, a log): closing it again would release
        # somebody else's lock.
        return
    lock.refs -= 1
    if lock.refs > 0:
        return
    if _LOCKS.get(lock.key) is lock:
        del _LOCKS[lock.key]
    try:
        os.close(lock.fd)  # inside the section: nobody sees the table without the lock still held
    except OSError:
        pass


def _drop_deferred() -> None:
    while True:
        try:
            lock = _DEFERRED.popleft()
        except IndexError:
            return
        _drop(lock)


def _settle() -> None:
    """Run releases that were queued just as a section was ending."""
    while _DEFERRED and threading.get_ident() not in _INSIDE:
        with _Table():
            pass


def _after_fork_in_child() -> None:
    # The mutex may have been held by a thread that does not exist in the child.
    global _LOCKS_MUTEX
    _LOCKS_MUTEX = threading.Lock()
    _INSIDE.clear()
    _DEFERRED.clear()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)


def _acquire(lock_path: str) -> _Lock:
    try:
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | _O_NOFOLLOW | _O_CLOEXEC, 0o600)
    except OSError as exc:
        raise StorageError("the sign guard lock file cannot be opened") from exc
    kept = False  # whether ``fd`` now belongs to a lock in the table
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise StorageError("the sign guard lock file is not a regular file")
        key = (info.st_dev, info.st_ino)
        with _Table():
            held = _LOCKS.get(key)
            if held is not None and held.pid == os.getpid():
                held.refs += 1
                return held
            if fcntl is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as exc:
                    raise StorageError(
                        "the sign guard is in use by another process (two signers on one guard file?)"
                    ) from exc
            lock = _Lock(fd, key)
            # In this order: an interruption between the two lines leaves a lock that nobody can take
            # until the process ends, never a table entry whose descriptor is closed.
            kept = True
            _LOCKS[key] = lock
            return lock
    except OSError as exc:
        raise StorageError("the sign guard lock file cannot be used") from exc
    finally:
        if not kept:
            # Refused, shared with a guard that is open already, or interrupted (a wait for the table
            # can be): this descriptor, and a lock taken through it, are not left behind.
            try:
                os.close(fd)
            except OSError:
                pass
        _settle()


def _release(lock: _Lock) -> None:
    # Queued first, dropped by a section afterwards.  Reached from a finalizer that runs inside the
    # section on this very thread, nothing more happens here: that section drops it.  Otherwise
    # ``_settle`` runs a section now.  Whatever interrupts this thread on the way (a wait for the
    # mutex can be), the reference is given back exactly once: by this call, or by the next
    # section that anyone runs.
    _DEFERRED.append(lock)
    _settle()


# -- the guard -------------------------------------------------------------------


class SignGuard:
    """Remembers the last signed message and refuses anything that conflicts with it."""

    def __init__(self, path: Union[str, "os.PathLike[str]", None]) -> None:
        self._path: Optional[str] = None if path is None else os.fspath(path)
        self._last: Optional[SignRecord] = None
        self._lock: Optional[_Lock] = None
        # The reference this guard holds on its lock, to be given back exactly once: ``pop`` on a
        # list either gets it or does not, also when two threads close the guard at one time.
        self._held: list[_Lock] = []
        self._closed = False
        self._pid = os.getpid()
        self._blocked = False  # a restore marker without a height: sign nothing
        self._floor: Optional[int] = None  # a restore marker: sign nothing at or below this height
        self._missing_floor: Optional[int] = None  # note_chain_height: no record, but the node has blocks
        if self._path is not None:
            self._last = self._load(self._path)  # before the lock file: a bad path creates nothing
            self._lock = _acquire(self._path + LOCK_SUFFIX)
            self._held.append(self._lock)
            try:
                with self._lock.mutex:
                    self._last = self._load(self._path)
                    if self._last is not None:
                        self._make_durable(self._path)
                        self._lock.mark_signed()
                    lost = self._last is None and self._lock.says_signed()
                self._read_markers(self._path)
                if lost and not self._blocked and self._floor is None:
                    raise StorageError(
                        "the sign guard file is missing although this guard has signed before: "
                        "put it back, or write a restore marker that says through which height "
                        "the validator may have signed (see the signguard module documentation)"
                    )
            except BaseException:
                self.close()
                raise

    @property
    def path(self) -> Optional[str]:
        return self._path

    @property
    def last(self) -> Optional[SignRecord]:
        """The last signature that was authorized (by this guard, or found in the file), or ``None``."""
        return self._last

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def blocked_by_restore(self) -> bool:
        """True while a restore marker without a ``signed_through`` height forbids every signature."""
        return self._blocked

    @property
    def restore_floor(self) -> Optional[int]:
        """The height at or below which a restore marker forbids signing, or ``None``."""
        return self._floor

    @property
    def missing_record_floor(self) -> Optional[int]:
        """The height at or below which :meth:`note_chain_height` forbids signing, or ``None``."""
        return self._missing_floor

    def close(self) -> None:
        """Release the lock.  A closed guard authorizes nothing.  Closing twice is harmless."""
        self._closed = True
        self._lock = None
        try:
            lock = self._held.pop()
        except (IndexError, AttributeError):  # given back already, or never taken
            return
        _release(lock)

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:  # pragma: no cover - interpreter shutdown
            pass

    # -- deciding ------------------------------------------------------------------

    def _usable(self) -> _Lock:
        """The lock, if this guard may still decide.  Raises :class:`StorageError` otherwise."""
        lock = self._lock
        if self._closed or lock is None:
            raise StorageError("the sign guard is closed")
        if os.getpid() != self._pid:
            raise StorageError("the sign guard was opened by another process (fork): open it again")
        assert self._path is not None
        try:
            info = os.stat(self._path + LOCK_SUFFIX, follow_symlinks=False)
        except OSError as exc:
            raise StorageError("the sign guard lock file is gone: someone else may hold the guard") from exc
        if (info.st_dev, info.st_ino) != lock.key:
            raise StorageError("the sign guard lock file was replaced: someone else may hold the guard")
        return lock

    def _current(self, path: str) -> Optional[SignRecord]:
        """The later of the record in the file and the record this guard remembers."""
        disk, memory = self._load(path), self._last
        if disk is None or memory is None:
            return memory if disk is None else disk
        if disk.position() != memory.position():
            return disk if disk.position() > memory.position() else memory
        if disk.digest != memory.digest:
            raise StorageError("the sign guard file holds another signature for the last signed slot")
        return memory

    def _forbidden_by_restore(self, height: int) -> bool:
        """Whether a restore marker, or a lost record, forbids every signature at ``height``."""
        if self._blocked or (self._floor is not None and height <= self._floor):
            return True
        return self._missing_floor is not None and height <= self._missing_floor

    @staticmethod
    def _allows(current: Optional[SignRecord], position: tuple[int, int, int], digest: bytes) -> bool:
        if current is None or position > current.position():
            return True
        return position == current.position() and digest == current.digest

    def would_allow(self, height: int, round_: int, step: str, digest: bytes) -> bool:
        """Whether :meth:`authorize` would allow this signature.  Changes nothing."""
        if not _valid_position(height, round_, step):
            return False
        if not isinstance(digest, bytes) or len(digest) != DIGEST_BYTES:
            return False
        position = (height, round_, _STEP_ORDER[step])
        if self._path is None:
            return not self._closed and self._allows(self._last, position, digest)
        if self._forbidden_by_restore(height):
            return False
        try:
            with self._usable().mutex:
                return self._allows(self._current(self._path), position, digest)
        except StorageError:
            return False

    def authorize(self, height: int, round_: int, step: str, digest: bytes) -> bool:
        """Decide whether a message may be signed, recording it durably first.

        Returns ``True`` only after the record is safely on disk (or the
        identical message was already recorded), ``False`` if signing would
        conflict with the record or is forbidden by a restore marker.  Raises
        :class:`StorageError`, leaving the guard unchanged, if the record
        cannot be read or written, or the guard is closed or no longer holds
        its lock: the caller must then not sign.
        """
        if not _valid_position(height, round_, step):
            return False
        if not isinstance(digest, bytes) or len(digest) != DIGEST_BYTES:
            return False
        record = SignRecord(height=height, round=round_, step=step, digest=digest)
        if self._path is None:
            if self._closed or not self._allows(self._last, record.position(), digest):
                return False
            self._last = record
            return True
        lock = self._usable()
        if self._forbidden_by_restore(height):
            return False
        with lock.mutex:
            if not self._allows(self._current(self._path), record.position(), digest):
                return False
            if record == self._last:
                return True  # this guard wrote it, or made it durable when it was opened
            self._persist(self._path, record)
            lock.mark_signed()  # after the record: a crash in between must not read as "record lost"
            self._last = record
            return True

    # -- what the node knows that the guard does not ---------------------------------

    def note_chain_height(self, chain_height: int, *, log_exists: bool = False) -> Optional[int]:
        """Tell the guard how far the node's own block store has got.  Call it before signing.

        A guard that has a file path and **no record**, in a node that has
        blocks (``chain_height >= 1``) or a write-ahead log, has lost its
        record, or belongs to a validator that is new on a running chain;
        the two cannot be told apart.  The validator signs at a height only
        after the block before it is in its store, so it can have signed at
        ``chain_height + 1`` at most: the guard then authorizes nothing at
        that height or below, and works as usual above it.  The node follows
        the chain for one height without signing.  If its block store was
        lost or rolled back as well, this is not enough: that is what the
        restore marker is for.

        Nothing changes if the guard holds a record, lives in memory only, or
        a restore marker with a ``signed_through`` height applies (the
        operator has said how far the validator got; that is also how an
        operator overrides this rule).  The floor is kept in memory: call
        this every time the guard is opened, after
        ``wal.reconcile_sign_guard`` if the node keeps a log (a log that
        shows signatures gives the guard its record back exactly, and then
        nothing needs to be sat out).  Returns the height at or below
        which nothing is signed because of this rule, or ``None``.  Raises
        :class:`StorageError` if the guard is closed or cannot be read.
        """
        if not _is_height(chain_height) or not isinstance(log_exists, bool):
            raise StorageError("note_chain_height needs a height and a bool")
        if self._path is None:
            return None
        with self._usable().mutex:
            if self._current(self._path) is not None:
                return self._missing_floor
            if self._floor is not None or (chain_height == 0 and not log_exists):
                return self._missing_floor
            floor = min(chain_height + 1, MAX_SAFE_INT)
            if self._missing_floor is None or floor > self._missing_floor:
                self._missing_floor = floor
            return self._missing_floor

    def raise_to(self, height: int, round_: int, step: str, digest: bytes) -> bool:
        """Record a signature that is known to have been made (it is in the write-ahead log).

        Unlike :meth:`authorize` this allows nothing and is not stopped by a
        restore marker: it only makes the guard more restrictive.  A slot
        later than the record is written durably and ``True`` is returned; an
        earlier one, or the identical one, changes nothing (``False``).
        Raises :class:`StorageError` if the guard holds *another* digest for
        exactly this slot (the guard and the log contradict each other), if
        the arguments are not a slot and a digest, or if the record cannot
        be read or written.
        """
        if not _valid_position(height, round_, step) or not isinstance(digest, bytes) or len(digest) != DIGEST_BYTES:
            raise StorageError("raise_to needs a height, a round, a step and a 32-byte digest")
        record = SignRecord(height=height, round=round_, step=step, digest=digest)
        if self._path is None:
            if self._closed:
                raise StorageError("the sign guard is closed")
            current, lock = self._last, None
        else:
            lock = self._usable()
            lock.mutex.acquire()
        try:
            if lock is not None:
                assert self._path is not None
                current = self._current(self._path)
            if current is not None and record.position() <= current.position():
                if record.position() == current.position() and digest != current.digest:
                    raise StorageError("the sign guard and the write-ahead log disagree about a signed slot")
                return False
            if lock is not None:
                assert self._path is not None
                self._persist(self._path, record)
                lock.mark_signed()
            self._last = record
            return True
        finally:
            if lock is not None:
                lock.mutex.release()

    # -- file handling -----------------------------------------------------------

    def _read_markers(self, path: str) -> None:
        blocked, floor = False, None
        for directory in _directories_above(path):
            marker = read_restore_marker(directory)
            if marker is None:
                continue
            if marker.signed_through is None:
                blocked = True
            elif floor is None or marker.signed_through > floor:
                floor = marker.signed_through
        self._blocked, self._floor = blocked, floor

    @staticmethod
    def _load(path: str) -> Optional[SignRecord]:
        data = _read_small_file(path, "sign guard file")
        if data is None:
            return None
        try:
            return SignRecord.from_obj(canonical_loads(data, _MAX_FILE_BYTES))
        except EncodingError as exc:
            raise StorageError("sign guard file is corrupt") from exc

    @staticmethod
    def _make_durable(path: str) -> None:
        """Sync a record that was found, and its directory entry.

        The process that wrote it may have died between the rename and the
        ``fsync`` of the directory.  The record is then visible but could be
        undone by a power failure, and an identical request is answered from
        it without writing: it must be durable before that happens.
        """
        try:
            for name, flags in ((path, os.O_RDONLY | _O_NOFOLLOW), (os.path.dirname(os.path.abspath(path)), os.O_RDONLY)):
                fd = os.open(name, flags | _O_CLOEXEC)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        except OSError as exc:
            raise StorageError("sign guard record could not be made durable") from exc

    @staticmethod
    def _persist(path: str, record: SignRecord) -> None:
        """Write ``record`` so that after a crash either the old or the new record is read."""
        try:
            _write_small_file(path, canonical_bytes(record.to_obj()))
        except OSError as exc:
            raise StorageError("sign guard record could not be written") from exc
