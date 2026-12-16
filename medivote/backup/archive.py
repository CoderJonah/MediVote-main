"""Encrypted, chunked, signed backup archives of a directory tree.

An archive can sit on storage nobody trusts: it is encrypted and
authenticated with the 32-byte *backup key*, and signed by the operator, so
whoever holds it can neither read it nor change it nor pass off an archive
of their own.  This module knows nothing about blocks; it backs up files.

File format, version 1
----------------------
::

    MEDIVOTE-BACKUP 1\\n                      magic line: format name and version
    <header>\\n                               canonical JSON (medivote.codec), one line
    frame*                                   the encrypted payload, in chunks
    <64 bytes>                               Ed25519 signature, then end of file

**Header** (exact key set; bytes as lower-case hex)::

    archive_id     32 random bytes, new for every archive
    chunk_size     plaintext bytes per chunk (64 .. 16 MiB)
    created_ms     Unix time in milliseconds, set by the creator
    file_count     number of regular files            } repeated from the
    total_bytes    sum of their sizes                 } manifest so that a
    manifest_hash  HMAC-SHA256 of the manifest        } listing needs no key
    key_check      16 bytes that depend only on the backup key and archive_id
    label          free text, at most 200 printable characters
    signer         32-byte Ed25519 public key of the operator

Everything in the header is readable by whoever stores the archive.
``manifest_hash`` is keyed (below) so that it identifies the content to key
holders without letting anyone else test guesses about what was backed up.

**Keys**, all HKDF-SHA256 from the backup key::

    chunk key      salt = archive_id, info = "medivote/backup/archive/chunk-key",    32 bytes
    key_check      salt = archive_id, info = "medivote/backup/archive/key-check",    16 bytes
    manifest key   no salt,           info = "medivote/backup/archive/manifest-key", 32 bytes

The chunk key is unique to the archive, so chunk nonces can be counters.
``key_check`` lets a wrong key be reported as a wrong key instead of as
corruption.  The manifest key does not depend on the archive, so the same
tree backed up twice under one key has the same ``manifest_hash``.

**Frame**: ``flag (1 byte: 0 = more follow, 1 = last) || length (4 bytes, big
endian) || ciphertext``.  The ciphertext is AES-256-GCM (16-byte tag
included in ``length``) of one chunk of the plaintext, with::

    nonce = flag || 00 00 00 || counter (8 bytes, big endian, from 0)
    aad   = header_hash || archive_id || counter (8 bytes) || flag
    header_hash = tagged_hash("medivote/backup/archive/header", magic line, header)

Every chunk but the last carries exactly ``chunk_size`` plaintext bytes; the
last carries 1 to ``chunk_size``.  Because the counter and the flag are
authenticated, chunks cannot be reordered, dropped, duplicated, moved to
another archive, or cut off after an earlier chunk, even by someone able to
re-sign the file.

**Plaintext**: ``manifest length (8 bytes, big endian) || manifest || file
contents``.  The manifest is canonical JSON ``{"entries": [...]}`` with
entries strictly sorted by path, each either ``{"mode": "dir", "path": p}``
or ``{"mode": "file", "path": p, "sha256": hex, "size": n}``.  Paths are
relative, ``/``-separated UTF-8.  The contents of the files follow in
manifest order with nothing in between.  Only directories and regular files
exist in an archive: no links, devices, owners, permission bits or times.

**Signature**: ``sigs`` tag ``"backup/archive"`` over ``header || SHA-256 of
every byte before the signature``.

Reading an archive
------------------
Checks run from cheap and keyless to expensive, and nothing is written until
all of them pass: magic and strict header decoding; the signer is one of the
trusted keys; the frame structure is walked and the signature checked (the
key is not used on data a trusted operator did not sign); the key check;
every chunk is decrypted and the manifest and every file hash checked; and
only then, for a restore, is the tree written to a temporary directory next
to the destination, synced, read back and compared with the manifest, and
renamed into place.  Each pass over the file is tied to the signed digest,
so an archive that changes between passes is rejected.

The header alone proves nothing.  :func:`read_archive_info` therefore needs
the trusted signers and checks the signature; the one function that returns
what a file merely *claims* says so in its name:
:func:`read_unverified_archive_info`.

``key_check`` is a pseudo-random function of the backup key and the public
``archive_id``.  It gives whoever stores the archive one more way to test a
guess of the key, at about the cost of the test they already have (decrypt
the first chunk and look at its tag), and it differs between archives made
with the same key.  It is safe because the key is 32 random bytes; nothing
here would protect a key derived from a password.

Paths
-----
Paths are validated when an archive is created and again when it is read,
so a tree that could not be restored is refused at backup time: absolute
paths, ``.`` and ``..``, empty components, backslashes, NULs, drive-letter
prefixes, components over 255 bytes, paths over 4096 bytes, duplicates, a
file used as a directory, a missing parent, and two paths that differ only
by letter case or canonical Unicode form are all errors, on both sides.

Creation is stricter than reading in one respect.  A new archive is also
refused if two of its paths would be one name on *some* file system:
different only in the cases an upper-casing table merges (a dotless i), in
Unicode compatibility form (NFKC, as ZFS can be set to fold), or in dots
and spaces at the end of a component (which Windows and FAT do not store).
Reading does not apply these extra rules, so no archive that was valid
before they existed is turned away.

None of this is what makes extraction safe; it only moves a failure from
restore time to backup time.  On any file system, a restore that meets a
colliding or altered name fails cleanly: directories and files are created
exclusively (never opened if they exist), and the tree that was written is
listed again and compared with the manifest before it is accepted.  A name
that is legal on POSIX but stored differently elsewhere (``report.`` on
FAT) and collides with nothing is therefore accepted at backup time and
refused, with nothing left behind, by a restore onto such a file system.

Symbolic links and races
------------------------
Nothing in a source tree or a restored tree is ever reached through a
symbolic link.  The source directory and the parent of the restore
destination are opened once (links in *those* two paths are the caller's
business and are followed); from then on every directory and file is opened
relative to an already open directory with ``O_NOFOLLOW``, one path
component at a time.  Consequences:

* Backup: a directory or file swapped for a link while the tree is being
  read makes the backup fail; it is never followed out of the tree.
* Restore: the temporary directory is held by descriptor from the moment
  it is made.  Swapping its name, or a directory inside it, for a link
  cannot redirect a single write or the read-back.  The final rename is
  relative to the open parent, never replaces anything but an empty
  directory, never follows a link at the destination, and afterwards the
  destination is checked to be the very directory (device and inode) that
  was written and verified; if it is not, the restore fails.

Not covered, because it cannot be: someone who may rename entries in the
parent of the destination can replace the restored directory a moment
*after* the restore has finished, exactly as they could replace any other
directory there.  Restore into a parent directory that only the operator
can write to (a sticky directory such as ``/tmp`` is also safe).  A process
running as the same user is not defended against at all.

Limits: the manifest (about 150 bytes per file) is held in memory, bounded
at 32 MiB and 200,000 entries; everything else streams, holding at most a
few chunks.  A source tree that changes while it is being read is detected
and the backup fails; take backups from a quiescent directory (or use
``medivote.backup.chain.backup_node``, which copies first).  Restored
directories are created with mode 0700 and files with 0600.  POSIX only:
directory file descriptors are required.
"""

from __future__ import annotations

import errno
import hashlib
import hmac
import os
import re
import secrets
import stat
import tempfile
import time
import unicodedata
from dataclasses import dataclass
from typing import Any, BinaryIO, Iterator, Protocol, Sequence, Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..codec import MAX_SAFE_INT, canonical_bytes, canonical_loads, from_hex, tagged_hash, to_hex
from ..crypto import sigs
from ..crypto.sigs import SigningKey
from ..errors import BackupError, EncodingError

PathArg = Union[str, "os.PathLike[str]"]
_Buffer = Union[bytes, bytearray, memoryview]

FORMAT_VERSION = 1
MAGIC = b"MEDIVOTE-BACKUP 1\n"
_MAGIC_FAMILY = b"MEDIVOTE-BACKUP "
KEY_BYTES = 32
ARCHIVE_ID_BYTES = 32
KEY_CHECK_BYTES = 16
HASH_BYTES = 32
GCM_TAG_BYTES = 16
MIN_CHUNK_SIZE = 64
MAX_CHUNK_SIZE = 16 * 1024 * 1024
DEFAULT_CHUNK_SIZE = 1 << 20
MAX_HEADER_BYTES = 4096
MAX_LABEL_CHARS = 200
MAX_MANIFEST_BYTES = 32 * 1024 * 1024
MAX_ENTRIES = 200_000
MAX_PATH_BYTES = 4096
MAX_NAME_BYTES = 255
MAX_CREATED_MS = 253_402_300_799_999  # 9999-12-31T23:59:59.999Z
SIG_TAG = "backup/archive"

_TAG_HEADER = "medivote/backup/archive/header"
_INFO_CHUNK_KEY = b"medivote/backup/archive/chunk-key"
_INFO_KEY_CHECK = b"medivote/backup/archive/key-check"
_INFO_MANIFEST_KEY = b"medivote/backup/archive/manifest-key"
_FLAG_MORE = 0
_FLAG_LAST = 1
_FRAME_HEAD_BYTES = 5
_IO_BLOCK = 1 << 16
_TEMP_PREFIX = ".medivote-restore-"  # fixed and short: the destination's own name may be 255 bytes
_HEADER_KEYS = frozenset(
    {
        "archive_id",
        "chunk_size",
        "created_ms",
        "file_count",
        "key_check",
        "label",
        "manifest_hash",
        "signer",
        "total_bytes",
    }
)
_DIR_KEYS = frozenset({"mode", "path"})
_FILE_KEYS = frozenset({"mode", "path", "sha256", "size"})
_DRIVE_PREFIX = re.compile(r"[A-Za-z]:")

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)
_DIR_OPEN = os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC
_DIR_OPEN_NOFOLLOW = _DIR_OPEN | _O_NOFOLLOW


@dataclass(frozen=True)
class ArchiveInfo:
    """What an archive says about itself.

    From :func:`read_unverified_archive_info` it is an unauthenticated claim
    that whoever stored the file could have written.  From every other
    function it comes from a header signed by a trusted key.
    """

    archive_id: bytes
    label: str
    created_ms: int
    signer: bytes
    file_count: int
    total_bytes: int
    manifest_hash: bytes


# -- small validators --------------------------------------------------------


def _int_in(value: Any, low: int, high: int, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise BackupError(f"{what} is not an integer between {low} and {high}")
    return value


def _check_key(key: Any) -> bytes:
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_BYTES:
        raise BackupError("the backup key must be exactly 32 bytes")
    return bytes(key)


def _check_trusted(trusted_signers: Any) -> frozenset[bytes]:
    if isinstance(trusted_signers, (bytes, bytearray, str)) or not isinstance(trusted_signers, Sequence):
        raise BackupError("trusted_signers must be a sequence of 32-byte public keys")
    out = set()
    for item in trusted_signers:
        if not isinstance(item, (bytes, bytearray)) or len(item) != sigs.PUBLIC_KEY_BYTES:
            raise BackupError("trusted_signers must be a sequence of 32-byte public keys")
        out.add(bytes(item))
    return frozenset(out)


def _check_label(label: Any) -> str:
    if not isinstance(label, str) or len(label) > MAX_LABEL_CHARS or not label.isprintable():
        raise BackupError(f"the label must be at most {MAX_LABEL_CHARS} printable characters")
    try:
        label.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise BackupError("the label is not valid Unicode") from exc
    return label


def _check_relpath(path: Any) -> str:
    """Validate one archive path.  The same rule guards creation and extraction."""
    if not isinstance(path, str) or not path:
        raise BackupError("archive path is empty or not a string")
    try:
        raw = path.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise BackupError(f"path is not valid UTF-8: {path!r}") from exc
    if len(raw) > MAX_PATH_BYTES:
        raise BackupError(f"path is too long: {path[:80]!r}...")
    if "\x00" in path:
        raise BackupError(f"path contains a NUL byte: {path!r}")
    if "\\" in path:
        raise BackupError(f"path contains a backslash: {path!r}")
    if path.startswith("/"):
        raise BackupError(f"path is absolute: {path!r}")
    if _DRIVE_PREFIX.match(path):
        raise BackupError(f"path starts with a drive letter: {path!r}")
    for part in path.split("/"):
        if not part:
            raise BackupError(f"path has an empty component: {path!r}")
        if part in (".", ".."):
            raise BackupError(f"path contains '.' or '..': {path!r}")
        if len(part.encode("utf-8")) > MAX_NAME_BYTES:
            raise BackupError(f"path component is too long: {path[:80]!r}...")
    return path


def _fold(path: str) -> str:
    """Key under which two paths collide on a case-insensitive or normalising file system."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", path).casefold())


def _fold_compat(path: str) -> str:
    """Like :func:`_fold` for file systems that normalise with the compatibility forms (NFKC, NFKD)."""
    folded = unicodedata.normalize("NFKC", unicodedata.normalize("NFD", path).casefold())
    return unicodedata.normalize("NFKC", folded.casefold())


def _fold_upper(path: str) -> str:
    """Like :func:`_fold` for file systems that compare upper-cased names (a dotless i equals an i there)."""
    return _fold(unicodedata.normalize("NFC", path).upper())


_FOLDS = (_fold, _fold_compat, _fold_upper)


def _collision_keys(path: str) -> tuple[str, ...]:
    """One key per kind of file system; two paths sharing any key could be one name somewhere.

    Dots and spaces at the end of a component are dropped as well: Windows
    and FAT do not store them, so ``a.`` and ``a`` are one file there.
    """
    keys = []
    for fold in _FOLDS:
        keys.append("/".join(part.rstrip(". ") for part in fold(path).split("/")))
    return tuple(keys)


# -- manifest ----------------------------------------------------------------


@dataclass(frozen=True)
class _Entry:
    path: str
    is_dir: bool
    size: int = 0
    sha256: bytes = b""

    def to_obj(self) -> dict[str, Any]:
        if self.is_dir:
            return {"mode": "dir", "path": self.path}
        return {"mode": "file", "path": self.path, "sha256": to_hex(self.sha256), "size": self.size}

    @classmethod
    def from_obj(cls, obj: Any) -> "_Entry":
        if not isinstance(obj, dict):
            raise BackupError("malformed manifest entry")
        keys = frozenset(obj)
        if keys == _DIR_KEYS and obj["mode"] == "dir":
            return cls(path=_check_relpath(obj["path"]), is_dir=True)
        if keys == _FILE_KEYS and obj["mode"] == "file":
            try:
                digest = from_hex(obj["sha256"], HASH_BYTES)
            except EncodingError as exc:
                raise BackupError("malformed file hash in the manifest") from exc
            size = _int_in(obj["size"], 0, MAX_SAFE_INT, "file size in the manifest")
            return cls(path=_check_relpath(obj["path"]), is_dir=False, size=size, sha256=digest)
        raise BackupError("malformed manifest entry (only 'file' and 'dir' are allowed)")


def _validate_entries(entries: Sequence[_Entry], *, creating: bool = False) -> None:
    """Enforce the tree rules on a manifest, whether just built or just decrypted.

    ``creating`` adds the collision rules that only new archives must meet
    (see "Paths" in the module documentation).
    """
    directories: set[str] = set()
    folded: tuple[dict[str, str], ...] = tuple({} for _ in _FOLDS)
    previous: str | None = None
    for entry in entries:
        path = _check_relpath(entry.path)
        if previous is not None:
            if path == previous:
                raise BackupError(f"duplicate path: {path!r}")
            if path < previous:
                raise BackupError(f"manifest is not sorted at {path!r}")
        previous = path
        keys = _collision_keys(path) if creating else (_fold(path),)
        for seen, key in zip(folded, keys):
            if key in seen:
                raise BackupError(
                    "paths differ only by letter case, Unicode form or trailing dots and spaces: "
                    f"{seen[key]!r} and {path!r}"
                )
            seen[key] = path
        parent = path.rpartition("/")[0]
        if parent and parent not in directories:
            raise BackupError(f"parent of {path!r} is missing from the manifest or is not a directory")
        if entry.is_dir:
            directories.add(path)


def _encode_manifest(entries: Sequence[_Entry]) -> bytes:
    try:
        data = canonical_bytes({"entries": [entry.to_obj() for entry in entries]})
    except EncodingError as exc:
        raise BackupError(f"the manifest cannot be encoded: {exc}") from exc
    if len(data) > MAX_MANIFEST_BYTES:
        raise BackupError("the manifest is too large (too many files for one archive)")
    return data


def _decode_manifest(data: bytes) -> list[_Entry]:
    try:
        obj = canonical_loads(data, max_bytes=MAX_MANIFEST_BYTES)
    except EncodingError as exc:
        raise BackupError(f"the manifest is not canonical JSON: {exc}") from exc
    if not isinstance(obj, dict) or set(obj) != {"entries"} or not isinstance(obj["entries"], list):
        raise BackupError("malformed manifest")
    if len(obj["entries"]) > MAX_ENTRIES:
        raise BackupError(f"too many entries (limit {MAX_ENTRIES})")
    entries = [_Entry.from_obj(item) for item in obj["entries"]]
    _validate_entries(entries)
    return entries


# -- header ------------------------------------------------------------------


@dataclass(frozen=True)
class _Header:
    archive_id: bytes
    chunk_size: int
    created_ms: int
    file_count: int
    key_check: bytes
    label: str
    manifest_hash: bytes
    signer: bytes
    total_bytes: int

    def to_obj(self) -> dict[str, Any]:
        return {
            "archive_id": to_hex(self.archive_id),
            "chunk_size": self.chunk_size,
            "created_ms": self.created_ms,
            "file_count": self.file_count,
            "key_check": to_hex(self.key_check),
            "label": self.label,
            "manifest_hash": to_hex(self.manifest_hash),
            "signer": to_hex(self.signer),
            "total_bytes": self.total_bytes,
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "_Header":
        if not isinstance(obj, dict) or frozenset(obj) != _HEADER_KEYS:
            raise BackupError("malformed archive header")
        try:
            return cls(
                archive_id=from_hex(obj["archive_id"], ARCHIVE_ID_BYTES),
                chunk_size=_int_in(obj["chunk_size"], MIN_CHUNK_SIZE, MAX_CHUNK_SIZE, "chunk size"),
                created_ms=_int_in(obj["created_ms"], 0, MAX_CREATED_MS, "creation time"),
                file_count=_int_in(obj["file_count"], 0, MAX_ENTRIES, "file count"),
                key_check=from_hex(obj["key_check"], KEY_CHECK_BYTES),
                label=_check_label(obj["label"]),
                manifest_hash=from_hex(obj["manifest_hash"], HASH_BYTES),
                signer=from_hex(obj["signer"], sigs.PUBLIC_KEY_BYTES),
                total_bytes=_int_in(obj["total_bytes"], 0, MAX_SAFE_INT, "total size"),
            )
        except EncodingError as exc:
            raise BackupError(f"malformed archive header: {exc}") from exc

    def encode(self) -> bytes:
        data = canonical_bytes(self.to_obj())
        if len(data) > MAX_HEADER_BYTES:
            raise BackupError("the archive header is too large")
        return data

    @classmethod
    def decode(cls, data: bytes) -> "_Header":
        try:
            obj = canonical_loads(data, max_bytes=MAX_HEADER_BYTES)
        except EncodingError as exc:
            raise BackupError(f"the archive header is not canonical JSON: {exc}") from exc
        return cls.from_obj(obj)

    def info(self) -> ArchiveInfo:
        return ArchiveInfo(
            archive_id=self.archive_id,
            label=self.label,
            created_ms=self.created_ms,
            signer=self.signer,
            file_count=self.file_count,
            total_bytes=self.total_bytes,
            manifest_hash=self.manifest_hash,
        )


# -- keys and chunk encryption -----------------------------------------------


def _hkdf(key: bytes, salt: bytes | None, info: bytes, length: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(key)


def _key_check(key: bytes, archive_id: bytes) -> bytes:
    return _hkdf(key, archive_id, _INFO_KEY_CHECK, KEY_CHECK_BYTES)


def _manifest_key(key: bytes) -> bytes:
    return _hkdf(key, None, _INFO_MANIFEST_KEY, 32)


def _manifest_hash(manifest_key: bytes, manifest: bytes) -> bytes:
    return hmac.new(manifest_key, manifest, hashlib.sha256).digest()


class _ChunkCipher:
    """AES-256-GCM for the chunks of one archive, bound to its header."""

    def __init__(self, key: bytes, header: _Header, header_bytes: bytes) -> None:
        self._aead = AESGCM(_hkdf(key, header.archive_id, _INFO_CHUNK_KEY, 32))
        self._aad_prefix = tagged_hash(_TAG_HEADER, MAGIC, header_bytes) + header.archive_id

    @staticmethod
    def _nonce(counter: int, flag: int) -> bytes:
        return bytes([flag, 0, 0, 0]) + counter.to_bytes(8, "big")

    def _aad(self, counter: int, flag: int) -> bytes:
        return self._aad_prefix + counter.to_bytes(8, "big") + bytes([flag])

    def seal(self, counter: int, flag: int, plaintext: bytes) -> bytes:
        return self._aead.encrypt(self._nonce(counter, flag), plaintext, self._aad(counter, flag))

    def open(self, counter: int, flag: int, ciphertext: bytes) -> bytes:
        try:
            return self._aead.decrypt(self._nonce(counter, flag), ciphertext, self._aad(counter, flag))
        except InvalidTag as exc:
            raise BackupError(
                f"chunk {counter} failed authentication: the archive was altered or its chunks rearranged"
            ) from exc


def _signed_message(header_bytes: bytes, digest: bytes) -> bytes:
    return header_bytes + digest


# -- file system helpers -----------------------------------------------------
#
# Everything below works on directory file descriptors.  A path is resolved
# once, when the caller's own directory is opened; after that nothing is
# reached through a name that someone else could have swapped for a link.


def _fsync_dir(path: str) -> None:
    """Flush a directory entry to disk where the platform supports it."""
    try:
        fd = os.open(path, _DIR_OPEN)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _fsync_fd(fd: int) -> None:
    """Flush an open directory to disk where the platform supports it."""
    try:
        os.fsync(fd)
    except OSError:
        pass


def _check_component(name: str) -> str:
    """A last guard below the path rules: one name, never a way up or out."""
    if not name or name in (".", "..") or "/" in name or "\x00" in name:
        raise BackupError(f"path escapes the destination: {name!r}")
    return name


def _split(relpath: str) -> tuple[str, str]:
    """``(parent directory, name)`` of an archive path; the parent of a top-level entry is ``""``."""
    parent, _, name = relpath.rpartition("/")
    return parent, name


class _Beneath:
    """Directories below one open directory, opened component by component without following links.

    :meth:`directory` returns a descriptor that belongs to this object and
    stays valid until the next call of :meth:`directory` or :meth:`close`.
    The last directory is kept open, and a request for something below it
    continues from there, so walking a sorted manifest costs one ``open`` per
    directory.
    """

    def __init__(self, root_fd: int) -> None:
        self._root_fd = root_fd
        self._path = ""
        self._fd = -1

    def directory(self, relpath: str) -> int:
        if not relpath:
            return self._root_fd
        if relpath == self._path:
            return self._fd
        if self._fd >= 0 and relpath.startswith(self._path + "/"):
            current, owned, remaining = self._fd, True, relpath[len(self._path) + 1 :]
        else:
            self.close()
            current, owned, remaining = self._root_fd, False, relpath
        self._path, self._fd = "", -1  # ``current`` is ours to close from here on
        try:
            for part in remaining.split("/"):
                try:
                    following = os.open(_check_component(part), _DIR_OPEN_NOFOLLOW, dir_fd=current)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                        raise BackupError(
                            f"not a directory (was it replaced by a link or a file while in use?): {relpath!r}"
                        ) from exc
                    raise
                if owned:
                    os.close(current)
                current, owned = following, True
        except BaseException:
            if owned:
                os.close(current)
            raise
        self._path, self._fd = relpath, current
        return current

    def close(self) -> None:
        if self._fd >= 0:
            os.close(self._fd)
        self._path, self._fd = "", -1


def _open_regular_at(name: str, dir_fd: int, what: str, shown: str) -> BinaryIO:
    """Open ``name`` inside an open directory for reading, refusing links and anything not a regular file."""
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC | _O_BINARY
    fd = os.open(_check_component(name), flags, dir_fd=dir_fd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise BackupError(f"{what} is not a regular file: {shown!r}")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _hash_file(name: str, dir_fd: int, what: str, shown: str) -> tuple[int, bytes]:
    digest = hashlib.sha256()
    size = 0
    with _open_regular_at(name, dir_fd, what, shown) as handle:
        while True:
            block = handle.read(_IO_BLOCK)
            if not block:
                break
            digest.update(block)
            size += len(block)
    return size, digest.digest()


def _is_inside(directory: str, path: str) -> bool:
    """True iff the absolute ``path`` is ``directory`` itself or lies beneath it."""
    try:
        return os.path.commonpath([directory, path]) == directory
    except ValueError:  # different drives
        return False


def _safe_join(root: str, relpath: str) -> str:
    """Join a validated archive path onto ``root``; raises unless the result stays strictly inside.

    Pure path arithmetic.  The tree itself is written through descriptors
    (:class:`_Beneath`, :func:`_check_component`), not through joined paths.
    """
    target = os.path.join(root, *relpath.split("/"))
    resolved = os.path.abspath(target)
    if resolved == root or not _is_inside(root, resolved):
        raise BackupError(f"path escapes the destination: {relpath!r}")
    return target


def _check_destination_at(parent_fd: int, name: str, shown: str) -> None:
    """Raise unless ``name`` inside the open directory is absent or an empty directory (and no link)."""
    try:
        status = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(status.st_mode):
        raise BackupError(f"restore destination is a symbolic link: {shown!r}")
    if not stat.S_ISDIR(status.st_mode):
        raise BackupError(f"restore destination exists and is not a directory: {shown!r}")
    fd = os.open(name, _DIR_OPEN_NOFOLLOW, dir_fd=parent_fd)
    try:
        with os.scandir(fd) as listing:
            if next(listing, None) is not None:
                raise BackupError(f"restore destination is not empty: {shown!r}")
    finally:
        os.close(fd)


def check_restore_destination(dest: str) -> None:
    """Raise unless ``dest`` (an absolute, normalised path) is absent or an empty directory whose parent exists.

    This is the early, friendly check.  The one that counts is made again,
    relative to the open parent directory, at the moment of the rename.
    """
    parent, name = os.path.split(dest)
    if not name:
        raise BackupError(f"restore destination cannot be the root of a file system: {dest!r}")
    if os.path.islink(dest):
        raise BackupError(f"restore destination is a symbolic link: {dest!r}")
    if not os.path.isdir(parent):
        raise BackupError(f"the parent directory of the restore destination does not exist: {dest!r}")
    parent_fd = os.open(parent, _DIR_OPEN)
    try:
        _check_destination_at(parent_fd, name, dest)
    finally:
        os.close(parent_fd)


def _is_same_directory(parent_fd: int, name: str, fd: int) -> bool:
    """True iff ``name`` inside the open directory is, right now, the directory open at ``fd`` (no link)."""
    try:
        found = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except OSError:
        return False
    held = os.fstat(fd)
    return stat.S_ISDIR(found.st_mode) and (found.st_dev, found.st_ino) == (held.st_dev, held.st_ino)


def _make_private_dir(parent_fd: int, parent: str, prefix: str) -> tuple[str, int]:
    """Make a new directory in the open directory ``parent_fd`` (whose path is ``parent``) and hold it.

    Returns its name and a descriptor.  The descriptor, not the name, is what
    the caller writes through, so it does not matter what happens to the name
    afterwards.  If the name was already taken over when it is opened (a
    link, or a directory with something in it), that is an error.
    """
    temp = tempfile.mkdtemp(prefix=prefix, dir=parent)
    name = os.path.basename(temp)
    try:
        fd = os.open(name, _DIR_OPEN_NOFOLLOW, dir_fd=parent_fd)
    except OSError as exc:
        try:
            os.rmdir(temp)
        except OSError:
            pass
        raise BackupError(f"the staging directory was replaced as soon as it was made: {exc}") from exc
    try:
        if os.listdir(fd):
            raise BackupError("the staging directory was replaced as soon as it was made: it is not empty")
    except BaseException:
        os.close(fd)
        raise
    return name, fd


def _remove_contents(root_fd: int) -> None:
    """Delete everything inside the directory open at ``root_fd``.  Best effort; follows no link."""
    beneath = _Beneath(root_fd)
    directories = [""]
    try:
        position = 0
        while position < len(directories):  # breadth first: a parent always precedes its children
            directory = directories[position]
            position += 1
            try:
                fd = beneath.directory(directory)
                with os.scandir(fd) as listing:
                    children = [(child.name, child.is_dir(follow_symlinks=False)) for child in listing]
            except (OSError, BackupError):
                continue
            for name, is_dir in children:
                if is_dir:
                    directories.append(f"{directory}/{name}" if directory else name)
                    continue
                try:
                    os.unlink(name, dir_fd=fd)
                except OSError:
                    pass
        for directory in reversed(directories[1:]):
            parent, name = _split(directory)
            try:
                os.rmdir(name, dir_fd=beneath.directory(parent))
            except (OSError, BackupError):
                pass
    finally:
        beneath.close()


def _discard_private_dir(parent_fd: int, name: str, fd: int) -> None:
    """Empty the directory open at ``fd`` and remove its name, if the name is still that directory."""
    _remove_contents(fd)
    try:
        if _is_same_directory(parent_fd, name, fd):
            os.rmdir(name, dir_fd=parent_fd)
    except OSError:
        pass


def _move_into_place(
    source_fd: int, source_name: str, target_fd: int, target_name: str, tree_fd: int, shown: str
) -> None:
    """Rename the directory open at ``tree_fd`` to ``target_name`` and prove that it is what arrived.

    Both names are relative to open directories.  The target must be absent
    or an empty directory; ``rename`` replaces nothing else and follows no
    link there.  Raises :class:`BackupError` if either name stopped being the
    directory that was written, before or after the rename.
    """
    _check_destination_at(target_fd, target_name, shown)
    if not _is_same_directory(source_fd, source_name, tree_fd):
        raise BackupError(
            "the staging directory was replaced while restoring "
            "(can someone else write to the parent of the destination?)"
        )
    os.rename(source_name, target_name, src_dir_fd=source_fd, dst_dir_fd=target_fd)
    if not _is_same_directory(target_fd, target_name, tree_fd):
        raise BackupError(f"the restore destination was replaced while restoring; do not use it: {shown!r}")
    _fsync_fd(target_fd)


def _special_kind(mode: int) -> str:
    if stat.S_ISFIFO(mode):
        return "named pipe"
    if stat.S_ISSOCK(mode):
        return "socket"
    if stat.S_ISBLK(mode):
        return "block device"
    if stat.S_ISCHR(mode):
        return "character device"
    return "special file"


# -- creating ----------------------------------------------------------------


def _scan_tree(root_fd: int) -> list[_Entry]:
    """List the open directory as sorted manifest entries, hashing every file.

    Refuses links and special files.  Every directory is entered through its
    parent's descriptor with ``O_NOFOLLOW``, so one that is swapped for a
    link after it was listed is an error, not a way out of the tree.
    """
    entries: list[_Entry] = []
    pending: list[str] = [""]
    beneath = _Beneath(root_fd)
    try:
        while pending:
            directory = pending.pop()
            fd = beneath.directory(directory)
            with os.scandir(fd) as listing:
                children = list(listing)
            prefix = directory + "/" if directory else ""
            for child in children:
                name = child.name
                try:
                    name.encode("utf-8")
                except UnicodeEncodeError as exc:
                    raise BackupError(f"file name is not valid UTF-8: {prefix + name!r}") from exc
                relpath = _check_relpath(prefix + name)
                if child.is_symlink():
                    raise BackupError(f"symbolic link in the backup source: {relpath!r}")
                if child.is_dir(follow_symlinks=False):
                    entries.append(_Entry(path=relpath, is_dir=True))
                    pending.append(relpath)
                elif child.is_file(follow_symlinks=False):
                    size, digest = _hash_file(name, fd, "backup source file", relpath)
                    entries.append(_Entry(path=relpath, is_dir=False, size=size, sha256=digest))
                else:
                    kind = _special_kind(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode)
                    raise BackupError(f"{kind} in the backup source: {relpath!r}")
                if len(entries) > MAX_ENTRIES:
                    raise BackupError(f"too many entries (limit {MAX_ENTRIES})")
    finally:
        beneath.close()
    entries.sort(key=lambda entry: entry.path)
    _validate_entries(entries, creating=True)
    return entries


def _plaintext(root_fd: int, manifest: bytes, entries: Sequence[_Entry], block: int) -> Iterator[bytes]:
    """The payload before encryption, in pieces of at most ``block`` bytes."""
    yield len(manifest).to_bytes(8, "big")
    for offset in range(0, len(manifest), block):
        yield manifest[offset : offset + block]
    beneath = _Beneath(root_fd)
    try:
        for entry in entries:
            if entry.is_dir:
                continue
            parent, name = _split(entry.path)
            digest = hashlib.sha256()
            remaining = entry.size
            with _open_regular_at(name, beneath.directory(parent), "backup source file", entry.path) as handle:
                while remaining:
                    piece = handle.read(min(block, remaining))
                    if not piece:
                        break
                    digest.update(piece)
                    remaining -= len(piece)
                    yield piece
                grew = bool(handle.read(1))
            if remaining or grew or digest.digest() != entry.sha256:
                raise BackupError(f"file changed while it was being backed up: {entry.path!r}")
    finally:
        beneath.close()


def _write_archive(
    out: BinaryIO,
    *,
    root_fd: int,
    header: _Header,
    manifest: bytes,
    entries: Sequence[_Entry],
    key: bytes,
    signer: SigningKey,
) -> None:
    header_bytes = header.encode()
    cipher = _ChunkCipher(key, header, header_bytes)
    digest = hashlib.sha256()

    def emit(data: bytes) -> None:
        digest.update(data)
        out.write(data)

    def emit_chunk(counter: int, flag: int, plaintext: bytes) -> None:
        sealed = cipher.seal(counter, flag, plaintext)
        emit(bytes([flag]) + len(sealed).to_bytes(4, "big"))
        emit(sealed)

    emit(MAGIC)
    emit(header_bytes + b"\n")
    size = header.chunk_size
    buffer = bytearray()
    held: bytes | None = None  # a full chunk kept back until we know whether it is the last
    counter = 0
    for piece in _plaintext(root_fd, manifest, entries, min(size, _IO_BLOCK)):
        buffer += piece
        while len(buffer) >= size:
            if held is not None:
                emit_chunk(counter, _FLAG_MORE, held)
                counter += 1
            held = bytes(buffer[:size])
            del buffer[:size]
    if buffer:
        if held is not None:
            emit_chunk(counter, _FLAG_MORE, held)
            counter += 1
        emit_chunk(counter, _FLAG_LAST, bytes(buffer))
    elif held is not None:
        emit_chunk(counter, _FLAG_LAST, held)
    else:  # pragma: no cover - the payload always holds the manifest
        raise BackupError("empty archive payload")
    out.write(signer.sign(SIG_TAG, _signed_message(header_bytes, digest.digest())))


def create_archive(
    source_dir: PathArg,
    out_path: PathArg,
    *,
    key: bytes,
    signer: SigningKey,
    label: str = "",
    created_ms: int | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> ArchiveInfo:
    """Back up the tree under ``source_dir`` into a new archive at ``out_path``.

    The archive appears at ``out_path`` complete or not at all.  An existing
    file is never overwritten.
    """
    key = _check_key(key)
    if not isinstance(signer, SigningKey):
        raise BackupError("signer must be a SigningKey")
    label = _check_label(label)
    if created_ms is None:
        created_ms = time.time_ns() // 1_000_000
    created_ms = _int_in(created_ms, 0, MAX_CREATED_MS, "created_ms")
    chunk_size = _int_in(chunk_size, MIN_CHUNK_SIZE, MAX_CHUNK_SIZE, "chunk_size")
    root = os.path.abspath(os.fspath(source_dir))
    out = os.path.abspath(os.fspath(out_path))
    out_dir = os.path.dirname(out)
    temp: str | None = None
    root_fd = -1
    try:
        if not os.path.isdir(root):
            raise BackupError(f"backup source is not a directory: {root!r}")
        if os.path.lexists(out):
            raise BackupError(f"refusing to overwrite an existing file: {out!r}")
        if not os.path.isdir(out_dir):
            raise BackupError(f"the directory for the archive does not exist: {out_dir!r}")
        if _is_inside(os.path.realpath(root), os.path.realpath(out_dir)):
            raise BackupError("the archive must not be written inside the directory being backed up")

        root_fd = os.open(root, _DIR_OPEN)  # held from here on: the tree is read through it, not through its path
        entries = _scan_tree(root_fd)
        manifest = _encode_manifest(entries)
        files = [entry for entry in entries if not entry.is_dir]
        archive_id = secrets.token_bytes(ARCHIVE_ID_BYTES)
        header = _Header(
            archive_id=archive_id,
            chunk_size=chunk_size,
            created_ms=created_ms,
            file_count=len(files),
            key_check=_key_check(key, archive_id),
            label=label,
            manifest_hash=_manifest_hash(_manifest_key(key), manifest),
            signer=signer.public_key,
            total_bytes=_int_in(sum(entry.size for entry in files), 0, MAX_SAFE_INT, "total size"),
        )
        fd, temp = tempfile.mkstemp(prefix="." + os.path.basename(out) + ".", suffix=".partial", dir=out_dir)
        with os.fdopen(fd, "wb") as handle:
            _write_archive(
                handle, root_fd=root_fd, header=header, manifest=manifest, entries=entries, key=key, signer=signer
            )
            handle.flush()
            os.fsync(handle.fileno())
        if os.path.lexists(out):
            raise BackupError(f"refusing to overwrite an existing file: {out!r}")
        os.replace(temp, out)
        temp = None
        _fsync_dir(out_dir)
        return header.info()
    except OSError as exc:
        raise BackupError(f"could not create the archive: {exc}") from exc
    finally:
        if root_fd >= 0:
            os.close(root_fd)
        if temp is not None:
            try:
                os.unlink(temp)
            except OSError:
                pass


# -- reading -----------------------------------------------------------------


def _read_exact(handle: BinaryIO, count: int) -> bytes:
    data = handle.read(count)
    if len(data) != count:
        raise BackupError("the archive is truncated")
    return data


def _read_frame_head(handle: BinaryIO, chunk_size: int) -> tuple[bytes, int, int]:
    head = _read_exact(handle, _FRAME_HEAD_BYTES)
    flag, length = head[0], int.from_bytes(head[1:], "big")
    if flag == _FLAG_MORE:
        if length != chunk_size + GCM_TAG_BYTES:
            raise BackupError("malformed archive: a chunk that is not the last has the wrong length")
    elif flag == _FLAG_LAST:
        if not GCM_TAG_BYTES < length <= chunk_size + GCM_TAG_BYTES:
            raise BackupError("malformed archive: the last chunk has an impossible length")
    else:
        raise BackupError("malformed archive: unknown chunk flag")
    return head, flag, length


def _read_prologue(handle: BinaryIO, digest: Any) -> tuple[_Header, bytes]:
    magic = handle.read(len(MAGIC))
    if magic != MAGIC:
        if magic.startswith(_MAGIC_FAMILY):
            raise BackupError("unsupported backup archive version")
        raise BackupError("not a MediVote backup archive")
    line = handle.readline(MAX_HEADER_BYTES + 2)
    if not line.endswith(b"\n") or len(line) > MAX_HEADER_BYTES + 1:
        raise BackupError("the archive header is truncated or too long")
    digest.update(magic)
    digest.update(line)
    header_bytes = line[:-1]
    return _Header.decode(header_bytes), header_bytes


@dataclass(frozen=True)
class _Scan:
    """What a keyless structural walk of an archive found."""

    header: _Header
    header_bytes: bytes
    digest: bytes
    signature: bytes


def _scan(handle: BinaryIO, trusted: frozenset[bytes]) -> _Scan:
    """Walk the archive without the key and authenticate it against ``trusted``."""
    handle.seek(0)
    digest = hashlib.sha256()
    header, header_bytes = _read_prologue(handle, digest)
    if header.signer not in trusted:
        raise BackupError(f"the archive is signed by a key that is not trusted: {to_hex(header.signer)}")
    while True:
        head, flag, length = _read_frame_head(handle, header.chunk_size)
        digest.update(head)
        remaining = length
        while remaining:
            block = handle.read(min(remaining, _IO_BLOCK))
            if not block:
                raise BackupError("the archive is truncated")
            digest.update(block)
            remaining -= len(block)
        if flag == _FLAG_LAST:
            break
    signature = _read_exact(handle, sigs.SIGNATURE_BYTES)
    if handle.read(1):
        raise BackupError("unexpected data after the archive signature")
    result = _Scan(header, header_bytes, digest.digest(), signature)
    if not sigs.verify(header.signer, SIG_TAG, _signed_message(header_bytes, result.digest), signature):
        raise BackupError("the archive signature is not valid: the archive was altered or is damaged")
    return result


class _Sink(Protocol):
    def begin(self, entries: Sequence[_Entry]) -> None: ...

    def start_file(self, entry: _Entry) -> None: ...

    def write(self, data: _Buffer) -> None: ...

    def end_file(self, entry: _Entry) -> None: ...


class _NullSink:
    """Verification only: nothing is written."""

    def begin(self, entries: Sequence[_Entry]) -> None:
        pass

    def start_file(self, entry: _Entry) -> None:
        pass

    def write(self, data: _Buffer) -> None:
        pass

    def end_file(self, entry: _Entry) -> None:
        pass


class _PayloadReader:
    """Consumes decrypted chunks: manifest first, then every file in order, checking each hash."""

    def __init__(self, header: _Header, manifest_key: bytes, sink: _Sink) -> None:
        self._header = header
        self._manifest_key = manifest_key
        self._sink = sink
        self._length = bytearray()
        self._manifest_size = -1
        self._manifest = bytearray()
        self.entries: list[_Entry] = []
        self._next = 0
        self._current: _Entry | None = None
        self._remaining = 0
        self._digest: Any = None
        self._done = False

    def feed(self, chunk: bytes) -> None:
        view = memoryview(chunk)
        position, end = 0, len(view)
        while position < end:
            if self._done:
                raise BackupError("unexpected data after the last file in the archive")
            if self._manifest_size < 0:
                take = min(8 - len(self._length), end - position)
                self._length += view[position : position + take]
                position += take
                if len(self._length) == 8:
                    size = int.from_bytes(self._length, "big")
                    if not 0 < size <= MAX_MANIFEST_BYTES:
                        raise BackupError("the manifest length is out of range")
                    self._manifest_size = size
            elif self._current is None:
                take = min(self._manifest_size - len(self._manifest), end - position)
                self._manifest += view[position : position + take]
                position += take
                if len(self._manifest) == self._manifest_size:
                    self._load_manifest()
            else:
                take = min(self._remaining, end - position)
                piece = view[position : position + take]
                self._digest.update(piece)
                self._sink.write(piece)
                position += take
                self._remaining -= take
                if self._remaining == 0:
                    self._finish_file()
                    self._advance()

    def finish(self) -> None:
        if not self._done:
            raise BackupError("the archive payload ends before all files are complete")

    def _load_manifest(self) -> None:
        manifest = bytes(self._manifest)
        self._manifest = bytearray()
        if not hmac.compare_digest(_manifest_hash(self._manifest_key, manifest), self._header.manifest_hash):
            raise BackupError("the manifest does not match the archive header")
        self.entries = _decode_manifest(manifest)
        files = [entry for entry in self.entries if not entry.is_dir]
        if len(files) != self._header.file_count:
            raise BackupError("the file count in the header does not match the manifest")
        if sum(entry.size for entry in files) != self._header.total_bytes:
            raise BackupError("the total size in the header does not match the manifest")
        self._sink.begin(self.entries)
        self._advance()

    def _advance(self) -> None:
        """Move to the next file that has content, completing directories and empty files on the way."""
        self._current = None
        while self._next < len(self.entries):
            entry = self.entries[self._next]
            self._next += 1
            if entry.is_dir:
                continue
            self._current = entry
            self._remaining = entry.size
            self._digest = hashlib.sha256()
            self._sink.start_file(entry)
            if entry.size:
                return
            self._finish_file()
            self._current = None
        self._done = True

    def _finish_file(self) -> None:
        entry = self._current
        assert entry is not None
        if not hmac.compare_digest(self._digest.digest(), entry.sha256):
            raise BackupError(f"file content does not match its hash in the manifest: {entry.path!r}")
        self._sink.end_file(entry)


def _decrypt_pass(handle: BinaryIO, scan: _Scan, key: bytes, sink: _Sink) -> list[_Entry]:
    """Decrypt the whole payload into ``sink`` and check it is the archive that was authenticated."""
    handle.seek(0)
    header, header_bytes = scan.header, scan.header_bytes
    prologue = MAGIC + header_bytes + b"\n"
    if handle.read(len(prologue)) != prologue:
        raise BackupError("the archive changed while it was being read")
    digest = hashlib.sha256(prologue)
    cipher = _ChunkCipher(key, header, header_bytes)
    reader = _PayloadReader(header, _manifest_key(key), sink)
    counter = 0
    while True:
        head, flag, length = _read_frame_head(handle, header.chunk_size)
        sealed = _read_exact(handle, length)
        digest.update(head)
        digest.update(sealed)
        reader.feed(cipher.open(counter, flag, sealed))
        counter += 1
        if flag == _FLAG_LAST:
            break
    signature = _read_exact(handle, sigs.SIGNATURE_BYTES)
    if handle.read(1) or signature != scan.signature or digest.digest() != scan.digest:
        raise BackupError("the archive changed while it was being read")
    reader.finish()
    return reader.entries


def _open_archive(path: PathArg) -> BinaryIO:
    name = os.fspath(path)
    fd = os.open(name, os.O_RDONLY | _O_NONBLOCK | _O_CLOEXEC | _O_BINARY)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise BackupError(f"not a regular file: {name!r}")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _authenticate(handle: BinaryIO, key: bytes, trusted: frozenset[bytes]) -> _Scan:
    scan = _scan(handle, trusted)
    if not hmac.compare_digest(_key_check(key, scan.header.archive_id), scan.header.key_check):
        raise BackupError("wrong backup key for this archive")
    return scan


def read_archive_info(path: PathArg, *, trusted_signers: Sequence[bytes]) -> ArchiveInfo:
    """Read the signed header of an archive.  No backup key is needed.

    The whole file is read; the signer must be one of ``trusted_signers`` and
    the signature valid, or :class:`BackupError` is raised.  The content
    stays unverified against the backup key; that is :func:`verify_archive`.

    ``trusted_signers`` is required.  To look at a header without checking
    who wrote it, call :func:`read_unverified_archive_info`.
    """
    if trusted_signers is None:
        raise BackupError(
            "read_archive_info needs trusted_signers; "
            "read_unverified_archive_info reads a header without checking who wrote it"
        )
    trusted = _check_trusted(trusted_signers)
    try:
        with _open_archive(path) as handle:
            return _scan(handle, trusted).header.info()
    except OSError as exc:
        raise BackupError(f"could not read the archive: {exc}") from exc


def read_unverified_archive_info(path: PathArg) -> ArchiveInfo:
    """Read what the first two lines of a file *claim*.  Nothing is authenticated.

    Whoever stored the file could have written every field, including the
    signer, the label and the creation time.  Good for telling an operator
    what a file says it is; never base a decision (which backup is newest,
    what to delete, what to restore) on it.
    """
    try:
        with _open_archive(path) as handle:
            return _read_prologue(handle, hashlib.sha256())[0].info()
    except OSError as exc:
        raise BackupError(f"could not read the archive: {exc}") from exc


def verify_archive(path: PathArg, *, key: bytes, trusted_signers: Sequence[bytes]) -> ArchiveInfo:
    """Fully verify an archive: signer, signature, key, every chunk, the manifest and every file hash."""
    key = _check_key(key)
    trusted = _check_trusted(trusted_signers)
    try:
        with _open_archive(path) as handle:
            scan = _authenticate(handle, key, trusted)
            _decrypt_pass(handle, scan, key, _NullSink())
            return scan.header.info()
    except OSError as exc:
        raise BackupError(f"could not read the archive: {exc}") from exc


class _TreeWriter:
    """Writes the files of an archive into a private directory that is held open.

    ``root`` is only the name the directory was made under; nothing is opened
    through it.  Every directory and file is created relative to ``root_fd``.
    """

    def __init__(self, root: str, root_fd: int) -> None:
        self._root = root
        self._beneath = _Beneath(root_fd)
        self._handle: BinaryIO | None = None

    def begin(self, entries: Sequence[_Entry]) -> None:
        for entry in entries:
            if entry.is_dir:
                parent, name = _split(entry.path)
                os.mkdir(_check_component(name), 0o700, dir_fd=self._beneath.directory(parent))

    def start_file(self, entry: _Entry) -> None:
        parent, name = _split(entry.path)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC | _O_BINARY
        fd = os.open(_check_component(name), flags, 0o600, dir_fd=self._beneath.directory(parent))
        self._handle = os.fdopen(fd, "wb")

    def write(self, data: _Buffer) -> None:
        assert self._handle is not None
        self._handle.write(data)

    def end_file(self, entry: _Entry) -> None:
        assert self._handle is not None
        self._handle.flush()
        os.fsync(self._handle.fileno())
        self._handle.close()
        self._handle = None

    def close(self) -> None:
        try:
            if self._handle is not None:
                self._handle.close()
                self._handle = None
        finally:
            self._beneath.close()


def _check_written_tree(root_fd: int, entries: Sequence[_Entry]) -> None:
    """Read back what was written and compare it with the manifest; then sync the directories."""
    expected = {entry.path for entry in entries}
    found: set[str] = set()
    beneath = _Beneath(root_fd)
    try:
        pending = [""]
        while pending:
            directory = pending.pop()
            with os.scandir(beneath.directory(directory)) as listing:
                children = [(child.name, child.is_dir(follow_symlinks=False)) for child in listing]
            prefix = directory + "/" if directory else ""
            for name, is_dir in children:
                found.add(prefix + name)
                if is_dir:
                    pending.append(prefix + name)
        if found != expected:
            raise BackupError("the restored tree does not match the manifest")
        for entry in entries:
            if entry.is_dir:
                try:
                    beneath.directory(entry.path)
                except (OSError, BackupError) as exc:
                    raise BackupError(f"restored directory is missing: {entry.path!r}") from exc
                continue
            parent, name = _split(entry.path)
            size, digest = _hash_file(name, beneath.directory(parent), "restored file", entry.path)
            if size != entry.size or not hmac.compare_digest(digest, entry.sha256):
                raise BackupError(f"restored file does not match the manifest: {entry.path!r}")
        for entry in reversed(entries):
            if entry.is_dir:
                os.fsync(beneath.directory(entry.path))
        os.fsync(root_fd)
    finally:
        beneath.close()


def _verify_open_archive(handle: BinaryIO, key: bytes, trusted: frozenset[bytes]) -> _Scan:
    """Signer, signature, key, every chunk, the manifest and every file hash.  Writes nothing."""
    scan = _authenticate(handle, key, trusted)
    _decrypt_pass(handle, scan, key, _NullSink())
    return scan


def _write_tree(handle: BinaryIO, scan: _Scan, key: bytes, tree: str, tree_fd: int) -> None:
    """Write the tree of a verified archive into the empty directory open at ``tree_fd``; read it back."""
    writer = _TreeWriter(tree, tree_fd)
    try:
        entries = _decrypt_pass(handle, scan, key, writer)
    finally:
        writer.close()
    _check_written_tree(tree_fd, entries)


def extract_archive(
    path: PathArg, dest_dir: PathArg, *, key: bytes, trusted_signers: Sequence[bytes]
) -> ArchiveInfo:
    """Verify an archive completely, then restore it to ``dest_dir``.

    ``dest_dir`` must be absent or an empty directory, and its parent must
    exist.  The tree is written to a temporary directory beside it and
    renamed into place only after every file has been synced and read back,
    so a failure at any point leaves ``dest_dir`` as it was.

    The parent of ``dest_dir`` is opened once and everything happens relative
    to it; see "Symbolic links and races" in the module documentation for
    what that does and does not protect against.
    """
    key = _check_key(key)
    trusted = _check_trusted(trusted_signers)
    dest = os.path.abspath(os.fspath(dest_dir))
    parent, name = os.path.split(dest)
    parent_fd = temp_fd = -1
    temp_name: str | None = None
    try:
        check_restore_destination(dest)
        parent_fd = os.open(parent, _DIR_OPEN)
        _check_destination_at(parent_fd, name, dest)
        with _open_archive(path) as handle:
            scan = _verify_open_archive(handle, key, trusted)  # everything is verified before anything is written
            temp_name, temp_fd = _make_private_dir(parent_fd, parent, _TEMP_PREFIX)
            _write_tree(handle, scan, key, os.path.join(parent, temp_name), temp_fd)
        _move_into_place(parent_fd, temp_name, parent_fd, name, temp_fd, dest)
        temp_name = None
        return scan.header.info()
    except OSError as exc:
        raise BackupError(f"could not restore the archive: {exc}") from exc
    finally:
        if temp_fd >= 0:
            if temp_name is not None:
                _discard_private_dir(parent_fd, temp_name, temp_fd)
            os.close(temp_fd)
        if parent_fd >= 0:
            os.close(parent_fd)
