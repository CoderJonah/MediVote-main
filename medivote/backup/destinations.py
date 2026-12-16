"""Where backup archives are stored.

A destination is a flat namespace of named objects.  It is **not trusted**:
everything read back from one is verified by the caller (see
``medivote.backup.manager``), so a destination only has to store bytes and
must never be given a way to write outside its own space.

Object names match ``^[A-Za-z0-9._-]{1,128}$`` and are never ``.`` or ``..``.
There are no directories inside a destination, so no name can traverse.

:class:`LocalDirectoryDestination` stores objects as files in one directory:
a second disk, an NFS share, a removable drive.  The directory is never
created for you.  That is deliberate: if a drive is not mounted, creating its
mount point would quietly send every backup to the system disk.

Remote object stores are not implemented; :class:`Destination` is the
protocol they would implement.
"""

from __future__ import annotations

import os
import re
import secrets
import shutil
import stat
from typing import Any, BinaryIO, Protocol, Union

from ..errors import BackupError

PathArg = Union[str, "os.PathLike[str]"]
_Names = list[str]

MAX_OBJECT_NAME_CHARS = 128
MAX_DESTINATION_NAME_CHARS = 64
_OBJECT_NAME = re.compile(r"[A-Za-z0-9._-]{1,128}")
_TEMP_SUFFIX = ".tmp~"  # '~' is outside the object-name alphabet: a temporary file is never an object
_COPY_BLOCK = 1 << 20

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)


def is_valid_object_name(name: Any) -> bool:
    """True iff ``name`` may be used as an object name at a destination."""
    return isinstance(name, str) and _OBJECT_NAME.fullmatch(name) is not None and name not in (".", "..")


def check_object_name(name: Any) -> str:
    """Return ``name`` if it is a valid object name, otherwise raise :class:`BackupError`."""
    if not is_valid_object_name(name):
        raise BackupError(f"invalid object name: {name!r}")
    return str(name)


class Destination(Protocol):
    """Storage for backup archives.  Every method raises :class:`BackupError` on failure."""

    name: str

    def put(self, object_name: str, source_path: PathArg) -> None:
        """Store the file at ``source_path`` as ``object_name``, atomically, replacing any old object."""
        ...

    def get(self, object_name: str, dest_path: PathArg) -> None:
        """Copy the object to the local file ``dest_path``."""
        ...

    def list(self) -> _Names:
        """The names of all objects, sorted."""
        ...

    def delete(self, object_name: str) -> None:
        """Remove the object.  Raises if it does not exist."""
        ...

    def exists(self, object_name: str) -> bool:
        """True iff the object exists."""
        ...


def _fsync_dir(path: str) -> None:
    try:
        fd = os.open(path, os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _open_regular(path: str, *, follow_links: bool) -> BinaryIO:
    """Open a regular file for reading.  Inside a destination, symbolic links are refused too."""
    flags = os.O_RDONLY | _O_NONBLOCK | _O_CLOEXEC | _O_BINARY
    fd = os.open(path, flags if follow_links else flags | _O_NOFOLLOW)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise BackupError(f"not a regular file: {path!r}")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _copy_atomically(source: BinaryIO, final: str) -> None:
    """Write ``source`` to ``final`` through a synced temporary file and a rename."""
    directory = os.path.dirname(final)
    temp = os.path.join(directory, f"{os.path.basename(final)}.{secrets.token_hex(8)}{_TEMP_SUFFIX}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC | _O_BINARY
    try:
        with os.fdopen(os.open(temp, flags, 0o600), "wb") as out:
            shutil.copyfileobj(source, out, _COPY_BLOCK)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, final)
    except BaseException:
        try:
            os.unlink(temp)
        except OSError:
            pass
        raise
    _fsync_dir(directory)


class LocalDirectoryDestination:
    """Objects stored as files in one existing directory."""

    def __init__(self, name: str, directory: PathArg) -> None:
        if (
            not isinstance(name, str)
            or not 1 <= len(name) <= MAX_DESTINATION_NAME_CHARS
            or not name.isprintable()
        ):
            raise BackupError("a destination name is 1 to 64 printable characters")
        self.name = name
        self._directory = os.path.abspath(os.fspath(directory))

    @property
    def directory(self) -> str:
        return self._directory

    def __repr__(self) -> str:
        return f"LocalDirectoryDestination({self.name!r}, {self._directory!r})"

    def _fail(self, action: str, exc: OSError) -> BackupError:
        return BackupError(f"destination {self.name!r}: could not {action}: {exc}")

    def _path(self, object_name: str) -> str:
        check_object_name(object_name)
        if not os.path.isdir(self._directory):
            raise BackupError(
                f"destination {self.name!r}: {self._directory!r} is not an existing directory"
            )
        return os.path.join(self._directory, object_name)

    def put(self, object_name: str, source_path: PathArg) -> None:
        final = self._path(object_name)
        try:
            if os.path.isdir(final) and not os.path.islink(final):
                raise BackupError(f"destination {self.name!r}: {object_name!r} is a directory")
            with _open_regular(os.fspath(source_path), follow_links=True) as source:
                _copy_atomically(source, final)
        except OSError as exc:
            raise self._fail(f"store {object_name!r}", exc) from exc

    def get(self, object_name: str, dest_path: PathArg) -> None:
        source_path = self._path(object_name)
        target = os.path.abspath(os.fspath(dest_path))
        try:
            with _open_regular(source_path, follow_links=False) as source:
                _copy_atomically(source, target)
        except OSError as exc:
            raise self._fail(f"fetch {object_name!r}", exc) from exc

    def list(self) -> _Names:
        if not os.path.isdir(self._directory):
            raise BackupError(
                f"destination {self.name!r}: {self._directory!r} is not an existing directory"
            )
        names = []
        try:
            with os.scandir(self._directory) as listing:
                for child in listing:
                    if is_valid_object_name(child.name) and child.is_file(follow_symlinks=False):
                        names.append(child.name)
        except OSError as exc:
            raise self._fail("list objects", exc) from exc
        return sorted(names)

    def delete(self, object_name: str) -> None:
        path = self._path(object_name)
        try:
            if not stat.S_ISREG(os.lstat(path).st_mode):
                raise BackupError(f"destination {self.name!r}: {object_name!r} is not a stored object")
            os.unlink(path)
            _fsync_dir(self._directory)
        except OSError as exc:
            raise self._fail(f"delete {object_name!r}", exc) from exc

    def exists(self, object_name: str) -> bool:
        path = self._path(object_name)
        try:
            return stat.S_ISREG(os.lstat(path).st_mode)
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise self._fail(f"look up {object_name!r}", exc) from exc
