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

Paths are validated identically when an archive is created and when it is
read, so a tree that could not be restored is refused at backup time:
absolute paths, ``.`` and ``..``, empty components, backslashes, NULs,
drive-letter prefixes, duplicates, a file used as a directory, a missing
parent, and two paths that differ only by letter case or Unicode
normalisation are all errors.

Limits: the manifest (about 150 bytes per file) is held in memory, bounded
at 32 MiB and 200,000 entries; everything else streams, holding at most a
few chunks.  A source tree that changes while it is being read is detected
and the backup fails; take backups from a quiescent directory.  Restored
directories are created with mode 0700 and files with 0600.  Written for
POSIX; not tested on Windows.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import shutil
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


@dataclass(frozen=True)
class ArchiveInfo:
    """What an archive says about itself.

    Returned by :func:`read_archive_info` without trusted keys it is an
    unauthenticated claim; from every other function it has been verified.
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


def _validate_entries(entries: Sequence[_Entry]) -> None:
    """Enforce the tree rules on a manifest, whether just built or just decrypted."""
    directories: set[str] = set()
    folded: dict[str, str] = {}
    previous: str | None = None
    for entry in entries:
        path = _check_relpath(entry.path)
        if previous is not None:
            if path == previous:
                raise BackupError(f"duplicate path: {path!r}")
            if path < previous:
                raise BackupError(f"manifest is not sorted at {path!r}")
        previous = path
        key = _fold(path)
        if key in folded:
            raise BackupError(
                f"paths differ only by letter case or Unicode form: {folded[key]!r} and {path!r}"
            )
        folded[key] = path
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


def _fsync_dir(path: str) -> None:
    """Flush a directory entry to disk where the platform supports it."""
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


def _open_regular(path: str, what: str) -> BinaryIO:
    """Open ``path`` for reading, refusing links and anything that is not a regular file."""
    fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC | _O_BINARY)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise BackupError(f"{what} is not a regular file: {path!r}")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def _hash_file(path: str, what: str) -> tuple[int, bytes]:
    digest = hashlib.sha256()
    size = 0
    with _open_regular(path, what) as handle:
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
    """Join a validated archive path onto ``root``; a second guard that it stays strictly inside."""
    target = os.path.join(root, *relpath.split("/"))
    resolved = os.path.abspath(target)
    if resolved == root or not _is_inside(root, resolved):
        raise BackupError(f"path escapes the destination: {relpath!r}")
    return target


def check_restore_destination(dest: str) -> None:
    """Raise unless ``dest`` is absent or an empty directory whose parent exists."""
    if os.path.islink(dest):
        raise BackupError(f"restore destination is a symbolic link: {dest!r}")
    if os.path.lexists(dest):
        if not os.path.isdir(dest):
            raise BackupError(f"restore destination exists and is not a directory: {dest!r}")
        with os.scandir(dest) as listing:
            if next(listing, None) is not None:
                raise BackupError(f"restore destination is not empty: {dest!r}")
    parent = os.path.dirname(dest)
    if not os.path.basename(dest) or not os.path.isdir(parent):
        raise BackupError(f"the parent directory of the restore destination does not exist: {dest!r}")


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


def _scan_tree(root: str) -> list[_Entry]:
    """List ``root`` as sorted manifest entries, hashing every file.  Refuses links and special files."""
    entries: list[_Entry] = []
    pending: list[tuple[str, str]] = [(root, "")]
    while pending:
        directory, prefix = pending.pop()
        with os.scandir(directory) as listing:
            children = list(listing)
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
                pending.append((child.path, relpath + "/"))
            elif child.is_file(follow_symlinks=False):
                size, digest = _hash_file(child.path, "backup source file")
                entries.append(_Entry(path=relpath, is_dir=False, size=size, sha256=digest))
            else:
                kind = _special_kind(child.stat(follow_symlinks=False).st_mode)
                raise BackupError(f"{kind} in the backup source: {relpath!r}")
            if len(entries) > MAX_ENTRIES:
                raise BackupError(f"too many entries (limit {MAX_ENTRIES})")
    entries.sort(key=lambda entry: entry.path)
    _validate_entries(entries)
    return entries


def _plaintext(root: str, manifest: bytes, entries: Sequence[_Entry], block: int) -> Iterator[bytes]:
    """The payload before encryption, in pieces of at most ``block`` bytes."""
    yield len(manifest).to_bytes(8, "big")
    for offset in range(0, len(manifest), block):
        yield manifest[offset : offset + block]
    for entry in entries:
        if entry.is_dir:
            continue
        path = os.path.join(root, *entry.path.split("/"))
        digest = hashlib.sha256()
        remaining = entry.size
        with _open_regular(path, "backup source file") as handle:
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


def _write_archive(
    out: BinaryIO,
    *,
    root: str,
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
    for piece in _plaintext(root, manifest, entries, min(size, _IO_BLOCK)):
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
    try:
        if not os.path.isdir(root):
            raise BackupError(f"backup source is not a directory: {root!r}")
        if os.path.lexists(out):
            raise BackupError(f"refusing to overwrite an existing file: {out!r}")
        if not os.path.isdir(out_dir):
            raise BackupError(f"the directory for the archive does not exist: {out_dir!r}")
        if _is_inside(os.path.realpath(root), os.path.realpath(out_dir)):
            raise BackupError("the archive must not be written inside the directory being backed up")

        entries = _scan_tree(root)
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
                handle, root=root, header=header, manifest=manifest, entries=entries, key=key, signer=signer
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


def read_archive_info(path: PathArg, *, trusted_signers: Sequence[bytes] | None = None) -> ArchiveInfo:
    """Read the header of an archive.  No key is needed.

    Without ``trusted_signers`` only the first two lines are read and the
    result is an **unauthenticated claim**.  With them, the whole file is
    read, and the signer must be one of the trusted keys and the signature
    valid, or :class:`BackupError` is raised.  The content stays unverified
    against the backup key either way; that is :func:`verify_archive`.
    """
    trusted = None if trusted_signers is None else _check_trusted(trusted_signers)
    try:
        with _open_archive(path) as handle:
            if trusted is None:
                return _read_prologue(handle, hashlib.sha256())[0].info()
            return _scan(handle, trusted).header.info()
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
    """Writes the files of an archive under a private temporary root."""

    def __init__(self, root: str) -> None:
        self._root = root
        self._handle: BinaryIO | None = None

    def begin(self, entries: Sequence[_Entry]) -> None:
        for entry in entries:
            if entry.is_dir:
                os.mkdir(_safe_join(self._root, entry.path), 0o700)

    def start_file(self, entry: _Entry) -> None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC | _O_BINARY
        self._handle = os.fdopen(os.open(_safe_join(self._root, entry.path), flags, 0o600), "wb")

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
        if self._handle is not None:
            self._handle.close()
            self._handle = None


def _check_written_tree(root: str, entries: Sequence[_Entry]) -> None:
    """Read back what was written and compare it with the manifest; then sync the directories."""
    expected = {entry.path for entry in entries}
    found: set[str] = set()
    pending = [(root, "")]
    while pending:
        directory, prefix = pending.pop()
        with os.scandir(directory) as listing:
            for child in listing:
                found.add(prefix + child.name)
                if child.is_dir(follow_symlinks=False):
                    pending.append((child.path, prefix + child.name + "/"))
    if found != expected:
        raise BackupError("the restored tree does not match the manifest")
    for entry in entries:
        path = _safe_join(root, entry.path)
        if entry.is_dir:
            if os.path.islink(path) or not os.path.isdir(path):
                raise BackupError(f"restored directory is missing: {entry.path!r}")
            continue
        size, digest = _hash_file(path, "restored file")
        if size != entry.size or not hmac.compare_digest(digest, entry.sha256):
            raise BackupError(f"restored file does not match the manifest: {entry.path!r}")
    for entry in reversed(entries):
        if entry.is_dir:
            _fsync_dir(_safe_join(root, entry.path))
    _fsync_dir(root)


def extract_archive(
    path: PathArg, dest_dir: PathArg, *, key: bytes, trusted_signers: Sequence[bytes]
) -> ArchiveInfo:
    """Verify an archive completely, then restore it to ``dest_dir``.

    ``dest_dir`` must be absent or an empty directory, and its parent must
    exist.  The tree is written to a temporary directory beside it and
    renamed into place only after every file has been synced and read back,
    so a failure at any point leaves ``dest_dir`` as it was.
    """
    key = _check_key(key)
    trusted = _check_trusted(trusted_signers)
    dest = os.path.abspath(os.fspath(dest_dir))
    parent = os.path.dirname(dest)
    temp: str | None = None
    try:
        check_restore_destination(dest)
        with _open_archive(path) as handle:
            scan = _authenticate(handle, key, trusted)
            _decrypt_pass(handle, scan, key, _NullSink())  # everything is verified before anything is written
            temp = tempfile.mkdtemp(prefix="." + os.path.basename(dest) + ".restore-", dir=parent)
            writer = _TreeWriter(temp)
            try:
                entries = _decrypt_pass(handle, scan, key, writer)
            finally:
                writer.close()
        _check_written_tree(temp, entries)
        check_restore_destination(dest)
        os.rename(temp, dest)
        temp = None
        _fsync_dir(parent)
        return scan.header.info()
    except OSError as exc:
        raise BackupError(f"could not restore the archive: {exc}") from exc
    finally:
        if temp is not None:
            shutil.rmtree(temp, ignore_errors=True)
