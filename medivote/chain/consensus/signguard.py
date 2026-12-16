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

The file is trusted to be the validator's own.  A missing file means "nothing
signed yet"; a file that cannot be read or decoded makes the guard refuse to
load, rather than silently forgetting what was signed.

``SignGuard(None)`` keeps the record in memory only: it protects one process
lifetime and nothing more.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any, Optional, Union

from ...codec import MAX_SAFE_INT, canonical_bytes, canonical_loads, from_hex, to_hex
from ...errors import EncodingError, StorageError
from .messages import MAX_ROUND, STEPS

DIGEST_BYTES = 32
_VERSION = 1
_MAX_FILE_BYTES = 4096
_STEP_ORDER = {step: index for index, step in enumerate(STEPS)}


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


class SignGuard:
    """Remembers the last signed message and refuses anything that conflicts with it."""

    def __init__(self, path: Union[str, "os.PathLike[str]", None]) -> None:
        self._path: Optional[str] = None if path is None else os.fspath(path)
        self._last: Optional[SignRecord] = None
        if self._path is not None:
            self._last = self._load(self._path)

    @property
    def path(self) -> Optional[str]:
        return self._path

    @property
    def last(self) -> Optional[SignRecord]:
        """The last signature that was authorized, or ``None``."""
        return self._last

    def would_allow(self, height: int, round_: int, step: str, digest: bytes) -> bool:
        """Whether :meth:`authorize` would allow this signature.  Changes nothing."""
        if not _valid_position(height, round_, step):
            return False
        if not isinstance(digest, bytes) or len(digest) != DIGEST_BYTES:
            return False
        if self._last is None:
            return True
        position = (height, round_, _STEP_ORDER[step])
        if position > self._last.position():
            return True
        return position == self._last.position() and digest == self._last.digest

    def authorize(self, height: int, round_: int, step: str, digest: bytes) -> bool:
        """Decide whether a message may be signed, recording it durably first.

        Returns ``True`` only after the record is safely on disk (or the
        identical message was already recorded), ``False`` if signing would
        conflict with the record.  Raises :class:`StorageError`, leaving the
        guard unchanged, if the record cannot be written: the caller must
        then not sign.
        """
        if not self.would_allow(height, round_, step, digest):
            return False
        record = SignRecord(height=height, round=round_, step=step, digest=digest)
        if record == self._last:
            return True
        if self._path is not None:
            self._persist(self._path, record)
        self._last = record
        return True

    # -- file handling -----------------------------------------------------------

    @staticmethod
    def _load(path: str) -> Optional[SignRecord]:
        try:
            with open(path, "rb") as handle:
                data = handle.read(_MAX_FILE_BYTES + 1)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise StorageError("sign guard file cannot be read") from exc
        try:
            return SignRecord.from_obj(canonical_loads(data, _MAX_FILE_BYTES))
        except EncodingError as exc:
            raise StorageError("sign guard file is corrupt") from exc

    @staticmethod
    def _persist(path: str, record: SignRecord) -> None:
        """Write ``record`` so that after a crash either the old or the new record is read."""
        data = canonical_bytes(record.to_obj())
        directory = os.path.dirname(os.path.abspath(path))
        temporary = path + ".tmp"
        try:
            # O_NOFOLLOW: a symbolic link planted at the temporary name must not make the
            # guard overwrite the file it points to (and then become that link itself).
            fd = os.open(
                temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600
            )
            try:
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
        except OSError as exc:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise StorageError("sign guard record could not be written") from exc
