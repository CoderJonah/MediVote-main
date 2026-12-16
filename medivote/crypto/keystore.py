"""Keys at rest: scrypt + AES-256-GCM, stored in small canonical-JSON files.

Every long-term secret in MediVote (validator, administrator, registrar and
trustee keys, voter keys, the backup recovery key) is written to disk only in
this form.

Format (a flat object of strings and integers, version 1)::

    {"cipher": "aes-256-gcm", "ct": hex, "kdf": "scrypt", "kind": str,
     "n": int, "nonce": hex(12), "p": 1, "public": str, "r": 8,
     "salt": hex(16), "version": 1}

``key = scrypt(NFKC(password) as UTF-8, salt, n, r=8, p=1, dklen=32)`` and
``ct = AES-256-GCM(key, nonce, secret, aad)`` where ``aad`` is a tagged hash of
every other field except the nonce (version, cipher, kdf, kind, public, n, r,
p, salt).  Nothing in the file can be changed without the tag failing.

Things to know
--------------
* ``kind`` and ``public`` are readable without the password, and are only
  authenticated once :func:`decrypt_key` succeeds.  Do not act on them before.
* A wrong password and a modified file are indistinguishable by design: both
  raise :class:`CryptoError` with :data:`DECRYPT_FAILED`.  The specific reason
  a file was rejected as malformed is kept on ``__cause__`` for debugging.
* Key derivation needs about ``128 * 8 * n`` bytes of memory: 32 MiB at the
  default ``n = 2**15`` and 1 GiB at the largest ``n = 2**20`` the format
  allows.  ``n`` is read from the file before anything is authenticated, so
  whoever can write the file chooses what one decryption attempt costs.
  :func:`decrypt_key` therefore refuses, before any key derivation, a file
  whose ``n`` is above ``max_scrypt_n``; the default limit is
  :data:`DEFAULT_MAX_DECRYPT_SCRYPT_N` (``2**17``: 128 MiB, a few tenths of a
  second).  A key that was deliberately written with a larger ``scrypt_n``
  must be read with ``max_scrypt_n`` set at least as high: an explicit choice
  of the caller, never of the file.  The refusal has its own message
  (:data:`KDF_TOO_COSTLY`); it depends only on the cost field, which is public,
  and on the caller's limit, never on the password.  If the memory for an
  allowed cost cannot be had, the error says so (:data:`KDF_FAILED`) instead
  of blaming the password.
* :func:`load_keyfile` follows symbolic links, like any ordinary read.
  :func:`save_keyfile` never writes through one: the final path component is
  replaced, or refused, as a name.
* Passwords are compared after Unicode NFKC normalisation, so the same
  password typed on different keyboards or systems gives the same key.  The
  NFKC tables grow with each Unicode version; a password made of characters
  that are not yet assigned in the running Python's Unicode data may
  normalise differently after an upgrade.
* Python cannot wipe secrets from memory.  The password and the decrypted
  secret live until the garbage collector frees them.
"""

from __future__ import annotations

import errno
import hashlib
import os
import secrets
import stat
import tempfile
import unicodedata
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..codec import canonical_bytes, canonical_loads, from_hex, tagged_hash, to_hex
from ..errors import CryptoError, EncodingError, StorageError

FORMAT_VERSION = 1
KDF_NAME = "scrypt"
CIPHER_NAME = "aes-256-gcm"
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32
MIN_SCRYPT_N = 2**10
MAX_SCRYPT_N = 2**20
DEFAULT_SCRYPT_N = 2**15
# The largest cost decrypt_key accepts from a file unless the caller allows
# more.  Four times the default cost, so the default written by encrypt_key
# can be raised twice without breaking readers that kept this limit.
DEFAULT_MAX_DECRYPT_SCRYPT_N = 2**17
SALT_BYTES = 16
NONCE_BYTES = 12
TAG_BYTES = 16
MAX_SECRET_BYTES = 16384
MAX_KIND_CHARS = 64
MAX_PUBLIC_CHARS = 1024
MAX_KEYFILE_BYTES = 64 * 1024
FILE_MODE = 0o600

DECRYPT_FAILED = "wrong password or corrupted key file"
KDF_FAILED = "scrypt key derivation failed (not enough memory?)"
KDF_TOO_COSTLY = (
    "key file asks for more scrypt work than allowed; "
    "pass max_scrypt_n to accept it if this key was written with a higher cost"
)

_TAG_AAD = "medivote/keystore/aad"
_FIELDS = frozenset(
    {"cipher", "ct", "kdf", "kind", "n", "nonce", "p", "public", "r", "salt", "version"}
)
# Errors from os.link that mean "this file system has no hard links".
_NO_HARD_LINKS = frozenset({errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP, errno.ENOSYS})


# Never block on a FIFO and never adopt a terminal when handed a strange path.
_OPEN_SAFELY = getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0)


class _Malformed(Exception):
    """Internal: an object is not a well-formed version-1 key file."""


@dataclass(frozen=True)
class _Parsed:
    kind: str
    public: str
    n: int
    salt: bytes
    nonce: bytes
    ciphertext: bytes


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _valid_n(n: object) -> bool:
    return (
        isinstance(n, int)
        and not isinstance(n, bool)
        and MIN_SCRYPT_N <= n <= MAX_SCRYPT_N
        and n & (n - 1) == 0
    )


def _valid_kind(kind: object) -> bool:
    return (
        isinstance(kind, str)
        and 1 <= len(kind) <= MAX_KIND_CHARS
        and kind.isascii()
        and kind.isprintable()
    )


def _valid_public(public: object) -> bool:
    if not isinstance(public, str) or len(public) > MAX_PUBLIC_CHARS:
        return False
    try:
        public.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _password_bytes(password: str) -> bytes:
    """NFKC-normalised UTF-8 password; rejects non-strings and the empty password."""
    if not isinstance(password, str):
        raise CryptoError("password must be a string")
    data: bytes | None
    try:
        data = unicodedata.normalize("NFKC", password).encode("utf-8")
    except UnicodeEncodeError:
        data = None
    # Raised outside the handler: a chained UnicodeEncodeError would carry the
    # password itself into tracebacks and logs.
    if data is None:
        raise CryptoError("password is not valid Unicode")
    if not data:
        raise CryptoError("password must not be empty")
    return data


def _aad(kind: str, public: str, n: int, salt: bytes) -> bytes:
    """Associated data: every field of the file except the nonce and ciphertext."""
    header = {
        "cipher": CIPHER_NAME,
        "kdf": KDF_NAME,
        "kind": kind,
        "n": n,
        "p": SCRYPT_P,
        "public": public,
        "r": SCRYPT_R,
        "salt": to_hex(salt),
        "version": FORMAT_VERSION,
    }
    return tagged_hash(_TAG_AAD, canonical_bytes(header))


def _derive(password: bytes, salt: bytes, n: int) -> bytes:
    # OpenSSL needs 128*r*(n + p + 2) bytes and refuses to start unless maxmem
    # allows it; its default limit (32 MiB) is just too small for n = 2**15.
    maxmem = 128 * SCRYPT_R * (n + SCRYPT_P + 2) + 2**20
    try:
        return hashlib.scrypt(
            password, salt=salt, n=n, r=SCRYPT_R, p=SCRYPT_P, maxmem=maxmem, dklen=SCRYPT_DKLEN
        )
    except (ValueError, MemoryError):
        # The parameters were validated by the caller, so what failed is the
        # allocation; the OpenSSL error text adds nothing useful.
        raise CryptoError(KDF_FAILED) from None


def _parse(obj: Any) -> _Parsed:
    """Strict structural validation of a key-file object.  Needs no password."""
    if not isinstance(obj, dict) or set(obj) != _FIELDS:
        raise _Malformed("wrong set of fields")
    if not _is_int(obj["version"]) or obj["version"] != FORMAT_VERSION:
        raise _Malformed("unsupported format version")
    if not isinstance(obj["kdf"], str) or obj["kdf"] != KDF_NAME:
        raise _Malformed("unsupported key derivation function")
    if not isinstance(obj["cipher"], str) or obj["cipher"] != CIPHER_NAME:
        raise _Malformed("unsupported cipher")
    if not _valid_n(obj["n"]):
        raise _Malformed("scrypt n must be a power of two in [2**10, 2**20]")
    if not _is_int(obj["r"]) or obj["r"] != SCRYPT_R:
        raise _Malformed("unsupported scrypt r")
    if not _is_int(obj["p"]) or obj["p"] != SCRYPT_P:
        raise _Malformed("unsupported scrypt p")
    if not _valid_kind(obj["kind"]):
        raise _Malformed("bad kind")
    if not _valid_public(obj["public"]):
        raise _Malformed("bad public label")
    ct_hex = obj["ct"]
    if not isinstance(ct_hex, str) or len(ct_hex) > 2 * (MAX_SECRET_BYTES + TAG_BYTES):
        raise _Malformed("ciphertext too large or not a string")
    try:
        salt = from_hex(obj["salt"], SALT_BYTES)
        nonce = from_hex(obj["nonce"], NONCE_BYTES)
        ciphertext = from_hex(ct_hex)
    except EncodingError as exc:
        raise _Malformed(str(exc)) from None
    if len(ciphertext) <= TAG_BYTES:
        raise _Malformed("ciphertext too short")
    return _Parsed(
        kind=obj["kind"],
        public=obj["public"],
        n=obj["n"],
        salt=salt,
        nonce=nonce,
        ciphertext=ciphertext,
    )


def encrypt_key(
    secret: bytes,
    password: str,
    *,
    kind: str,
    public: str = "",
    scrypt_n: int = DEFAULT_SCRYPT_N,
) -> dict[str, Any]:
    """Encrypt ``secret`` under ``password``; returns a canonical-JSON-safe dict.

    ``kind`` says what the key is for (printable ASCII, 1 to 64 characters) and
    ``public`` is a free label, normally the public key in hex (at most 1024
    characters).  Both are stored in the clear and authenticated.
    """
    if not isinstance(secret, (bytes, bytearray)) or not 1 <= len(secret) <= MAX_SECRET_BYTES:
        raise CryptoError("secret must be between 1 and 16384 bytes")
    if not _valid_kind(kind):
        raise CryptoError("kind must be 1 to 64 printable ASCII characters")
    if not _valid_public(public):
        raise CryptoError("public must be a string of at most 1024 characters")
    if not _valid_n(scrypt_n):
        raise CryptoError("scrypt n must be a power of two in [2**10, 2**20]")
    pw = _password_bytes(password)
    salt = secrets.token_bytes(SALT_BYTES)
    nonce = secrets.token_bytes(NONCE_BYTES)
    key = _derive(pw, salt, scrypt_n)
    ciphertext = AESGCM(key).encrypt(nonce, bytes(secret), _aad(kind, public, scrypt_n, salt))
    return {
        "cipher": CIPHER_NAME,
        "ct": to_hex(ciphertext),
        "kdf": KDF_NAME,
        "kind": kind,
        "n": scrypt_n,
        "nonce": to_hex(nonce),
        "p": SCRYPT_P,
        "public": public,
        "r": SCRYPT_R,
        "salt": to_hex(salt),
        "version": FORMAT_VERSION,
    }


def decrypt_key(
    obj: dict[str, Any],
    password: str,
    *,
    max_scrypt_n: int = DEFAULT_MAX_DECRYPT_SCRYPT_N,
) -> tuple[str, bytes]:
    """Return ``(kind, secret)``.

    Raises :class:`CryptoError` with the message :data:`DECRYPT_FAILED` for a
    wrong password and for any object that is malformed or was modified, so a
    caller (or an attacker watching error messages) cannot tell them apart.
    The only other failures are an unusable ``password`` or ``max_scrypt_n``
    argument, :data:`KDF_TOO_COSTLY` when the file's scrypt cost is above
    ``max_scrypt_n`` (decided before any key derivation, from the file's
    public cost field alone), and :data:`KDF_FAILED` when scrypt cannot get
    its memory.

    ``max_scrypt_n`` bounds the work an unauthenticated file can demand: about
    ``1024 * max_scrypt_n`` bytes of memory per attempt.  Raise it (up to
    :data:`MAX_SCRYPT_N`) only for keys you know were written with a higher
    ``scrypt_n``.
    After success ``obj["kind"]`` and ``obj["public"]`` are authentic.
    """
    if not _valid_n(max_scrypt_n):
        raise CryptoError("max_scrypt_n must be a power of two in [2**10, 2**20]")
    pw = _password_bytes(password)
    try:
        parsed = _parse(obj)
    except _Malformed as exc:
        raise CryptoError(DECRYPT_FAILED) from exc
    if parsed.n > max_scrypt_n:
        raise CryptoError(KDF_TOO_COSTLY)
    key = _derive(pw, parsed.salt, parsed.n)
    try:
        secret = AESGCM(key).decrypt(
            parsed.nonce, parsed.ciphertext, _aad(parsed.kind, parsed.public, parsed.n, parsed.salt)
        )
    except InvalidTag:
        raise CryptoError(DECRYPT_FAILED) from None
    return parsed.kind, secret


# -- key files -----------------------------------------------------------------


def _path(path: str | os.PathLike[str]) -> str:
    try:
        target = os.fspath(path)
    except TypeError as exc:
        raise StorageError("key file path must be a string or a path object") from exc
    if not isinstance(target, str) or not target or "\x00" in target:
        raise StorageError("key file path must be a non-empty string")
    return target


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def _fsync_directory(directory: str) -> None:
    fd = os.open(directory, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _place_new(tmp: str, target: str) -> None:
    """Move ``tmp`` to ``target`` only if ``target`` does not exist.

    A hard link is atomic and never replaces an existing name, so two writers
    racing for the same path cannot silently destroy each other's key.  File
    systems without hard links fall back to check-then-rename.
    """
    try:
        os.link(tmp, target)
    except FileExistsError:
        raise
    except OSError as exc:
        if exc.errno not in _NO_HARD_LINKS:
            raise
        if os.path.lexists(target):
            raise FileExistsError(errno.EEXIST, "key file already exists", target) from None
        os.replace(tmp, target)
        return
    try:
        os.unlink(tmp)
    except OSError:
        pass  # the key file is in place; a stray link to it is harmless


def save_keyfile(
    path: str | os.PathLike[str], obj: dict[str, Any], *, overwrite: bool = False
) -> None:
    """Write an encrypted key object to ``path`` atomically, with mode 0600.

    The bytes go to a temporary file in the same directory, are fsynced, and
    only then moved into place; the directory is fsynced afterwards.  A crash
    leaves either the old file or the new one, never a partial one.  Refuses
    anything that is not the output of :func:`encrypt_key` (so a plaintext
    secret cannot be written by mistake) and refuses to replace an existing
    file unless ``overwrite`` is true.  Raises :class:`StorageError`.
    """
    target = _path(path)
    try:
        _parse(obj)
    except _Malformed as exc:
        raise StorageError("refusing to write: not an encrypted key object") from exc
    data = canonical_bytes(obj)
    if len(data) > MAX_KEYFILE_BYTES:
        raise StorageError("key file would be too large")
    directory, name = os.path.split(target)
    directory = directory or "."
    if not name:
        raise StorageError("key file path must name a file")
    if not overwrite and os.path.lexists(target):
        raise StorageError("key file already exists; refusing to overwrite")
    tmp: str | None = None
    try:
        fd, tmp = tempfile.mkstemp(dir=directory, prefix="." + name + ".", suffix=".tmp")
        try:
            os.fchmod(fd, FILE_MODE)
            _write_all(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        if overwrite:
            os.replace(tmp, target)
        else:
            _place_new(tmp, target)
        tmp = None
    except FileExistsError as exc:
        raise StorageError("key file already exists; refusing to overwrite") from exc
    except OSError as exc:
        raise StorageError(f"could not write key file: {exc.strerror or exc}") from exc
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    try:
        _fsync_directory(directory)
    except OSError as exc:
        raise StorageError(
            f"key file was written but its directory could not be synced: {exc.strerror or exc}"
        ) from exc


def load_keyfile(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Read a key file written by :func:`save_keyfile`.

    Refuses anything that is not a regular file, files over 64 KiB, JSON that
    is not canonical, and objects that are not well-formed key files.  Raises
    :class:`StorageError`.  The result is *not* authenticated until
    :func:`decrypt_key` succeeds on it.
    """
    target = _path(path)
    try:
        fd = os.open(target, os.O_RDONLY | _OPEN_SAFELY)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise StorageError("key file is not a regular file")
            if info.st_size > MAX_KEYFILE_BYTES:
                raise StorageError("key file is too large")
            chunks: list[bytes] = []
            remaining = MAX_KEYFILE_BYTES + 1
            while remaining > 0:
                chunk = os.read(fd, remaining)
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
        finally:
            os.close(fd)
    except OSError as exc:
        raise StorageError(f"could not read key file: {exc.strerror or exc}") from exc
    data = b"".join(chunks)
    if len(data) > MAX_KEYFILE_BYTES:
        raise StorageError("key file is too large")
    try:
        obj = canonical_loads(data, max_bytes=MAX_KEYFILE_BYTES)
        _parse(obj)
    except EncodingError as exc:
        raise StorageError("key file is not canonical JSON") from exc
    except _Malformed as exc:
        raise StorageError("key file is malformed") from exc
    result: dict[str, Any] = obj
    return result
