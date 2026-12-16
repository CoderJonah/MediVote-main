"""A write-ahead log of one validator's own consensus state for the current height.

The :class:`SignGuard` stops a restarted validator from signing twice, but it
remembers one record only, so the validator comes back not knowing what it is
locked on (see the module docstring of ``core``).  The write-ahead log keeps
what the guard cannot: every state change of this validator's own state
machine for the height it is working on, in order:

=================  ==========================================================
``RoundEntered``   the validator entered a round (StartRound)
``ValueLogged``    the bytes of a value, once per value, before any proposal
                   that carries it
``ProposalLogged`` a proposal header: one the validator signed itself, or one
                   it accepted (prevoted for, or saw a quorum of prevotes for)
``VoteSigned``     a prevote or precommit the validator signed
``PolkaSeen``      lines 36-43 of the algorithm fired: the quorum of prevotes
                   that set validValue/validRound and, if ``locked``,
                   lockedValue/lockedRound, with the prevotes themselves
``UnknownLock``    the validator restarted from the sign guard alone and may
                   be locked on a value it has forgotten
=================  ==========================================================

``ConsensusCore`` appends a record, and waits for it to be on disk, *before*
it releases the message that depends on it (the same rule as the sign guard),
and replays the records when it is constructed.

File format
-----------
One record per line::

    <64 hex digits> <canonical JSON>\\n

The hex digits are ``tagged_hash("medivote/consensus/wal", previous, json)``
where ``previous`` is the digest of the line before (32 zero bytes for the
first line).  The chain makes every record depend on all earlier ones, so a
line that was changed, dropped, repeated, reordered or copied from another log
is detected.  The first line is a header that names the chain, the height and
the validator; the chain binds all later lines to it.

Every append is one ``write`` followed by ``fsync``.  A crash can therefore
leave at most the last line unfinished, and nothing after it:

* A **torn final record** (the bytes after the last newline, which must look
  like the beginning of a line: digest digits, a space, no control characters;
  and may end in zero bytes) is discarded and cut off when the log is opened.  The message that depended on it was never
  released, because release waits for the ``fsync``.  (A complete record followed by one
  byte that is not its newline is not torn but damaged, and raises.)
* **Anything else** that does not verify (a bad digest, JSON that is not
  canonical, an unknown record, a line that is too long, a file that does not
  start with a header) raises :class:`StorageError`.  The log is never
  silently shortened in the middle: a lost lock is worse than a validator
  that will not start.

The checksum is not a signature.  Like the sign guard file, the log is trusted
to be the validator's own: whoever can rewrite it can already make the
validator misbehave.

The log and the sign guard
--------------------------
Every signature is authorized by the sign guard, then written here, then
released; so the log never holds a signature the guard did not see, and a
guard file that shows less than the log is *older* than the log (put back
from a copy, or lost and created again).  :func:`reconcile_sign_guard` raises
such a guard to the last signature in the log before anything is signed;
:func:`signed_slots` lists what the log shows as signed.  The node should call
it with the records :meth:`WriteAheadLog.begin` returned (``ConsensusCore``
alone brings the guard up to date only when it sends its votes again).

One log per height
------------------
:meth:`WriteAheadLog.begin` is called (by ``ConsensusCore``) with the height
it is about to work on.  A log left from an *earlier* height is emptied: that
height is over.  A log from a *later* height, or from another chain or
validator, is refused and left untouched.  The caller may equally well use a
new path for every height.

The file is opened without following a symbolic link, must be a regular file,
is created with mode ``0600`` and (where the platform has ``flock``) is locked
for as long as the :class:`WriteAheadLog` is open, so two processes, or two
cores in one process, cannot write to one log.  Call :meth:`close` before
opening the same path again.

The log grows with the number of rounds of the height (per round at most one
round line, two value lines of up to ``max_value_bytes`` each, two proposal
headers, two votes and one quorum of prevotes) and is read into memory whole
when it is opened.
"""

from __future__ import annotations

import os
import stat
from dataclasses import dataclass
from typing import Any, Iterable, Optional, Union

from ...codec import MAX_SAFE_INT, canonical_bytes, canonical_loads, from_hex, tagged_hash, to_hex
from ...crypto.sigs import PUBLIC_KEY_BYTES
from ...errors import ChainError, EncodingError, StorageError
from ..commit import HASH_BYTES, SIG_TAG_VOTE, vote_sign_bytes
from ..validators import MAX_VALIDATORS
from .messages import (
    DEFAULT_MAX_VALUE_BYTES,
    MAX_ROUND,
    PROPOSE,
    SIG_TAG_PROPOSAL,
    STEPS,
    ProposalHeader,
    Vote,
    proposal_sign_bytes,
)
from .signguard import SignGuard, SignRecord

try:  # POSIX only; without it the log is simply not locked
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

WAL_VERSION = 1
_TAG = "medivote/consensus/wal"
_ZERO = bytes(32)
_DIGEST_HEX = 64
_RECORD_SLACK = 128 * 1024  # room for a quorum of prevotes from MAX_VALIDATORS validators
_READ_CHUNK = 1 << 20
_HEX = frozenset(b"0123456789abcdef")
_CONTROL = bytes(range(32))


# -- records -------------------------------------------------------------------


@dataclass(frozen=True)
class RoundEntered:
    round: int


@dataclass(frozen=True)
class ValueLogged:
    value: bytes


@dataclass(frozen=True)
class ProposalLogged:
    header: ProposalHeader


@dataclass(frozen=True)
class VoteSigned:
    vote: Vote


@dataclass(frozen=True)
class PolkaSeen:
    """A quorum of prevotes for ``value_id`` in ``round``.  ``locked`` says that the
    validator locked on the value (and will precommit it), not only noted it as valid."""

    round: int
    value_id: bytes
    locked: bool
    prevotes: tuple[Vote, ...]


@dataclass(frozen=True)
class UnknownLock:
    """The validator may be locked, in ``round`` or earlier, on a value it does not know."""

    round: int


WalRecord = Union[RoundEntered, ValueLogged, ProposalLogged, VoteSigned, PolkaSeen, UnknownLock]


def _is_round(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_ROUND


def record_to_obj(record: WalRecord) -> dict[str, Any]:
    if isinstance(record, RoundEntered):
        return {"kind": "round", "round": record.round}
    if isinstance(record, ValueLogged):
        return {"kind": "value", "value": to_hex(record.value)}
    if isinstance(record, ProposalLogged):
        return {"header": record.header.to_obj(), "kind": "proposal"}
    if isinstance(record, VoteSigned):
        return {"kind": "vote", "vote": record.vote.to_obj()}
    if isinstance(record, PolkaSeen):
        return {
            "kind": "polka",
            "locked": record.locked,
            "prevotes": [vote.to_obj() for vote in record.prevotes],
            "round": record.round,
            "value_id": to_hex(record.value_id),
        }
    if isinstance(record, UnknownLock):
        return {"kind": "unknown_lock", "round": record.round}
    raise StorageError("not a write-ahead log record")


def _keys(obj: dict[str, Any], *names: str) -> None:
    if set(obj) != set(names) | {"kind"}:
        raise StorageError("malformed write-ahead log record")


def record_from_obj(obj: Any, max_value_bytes: int = DEFAULT_MAX_VALUE_BYTES) -> WalRecord:
    """Strict decoding of one record.  Raises :class:`StorageError`.

    Only the structure is checked here.  Whether the signatures verify and the
    records make sense together is checked by ``ConsensusCore`` when it
    replays them.
    """
    if not isinstance(obj, dict):
        raise StorageError("malformed write-ahead log record")
    kind = obj.get("kind")
    try:
        if kind == "round" or kind == "unknown_lock":
            _keys(obj, "round")
            if not _is_round(obj["round"]):
                raise StorageError("round out of range in the write-ahead log")
            return RoundEntered(obj["round"]) if kind == "round" else UnknownLock(obj["round"])
        if kind == "value":
            _keys(obj, "value")
            text = obj["value"]
            if not isinstance(text, str) or len(text) > 2 * max_value_bytes:
                raise StorageError("value missing or too large in the write-ahead log")
            return ValueLogged(from_hex(text))
        if kind == "proposal":
            _keys(obj, "header")
            return ProposalLogged(ProposalHeader.from_obj(obj["header"]))
        if kind == "vote":
            _keys(obj, "vote")
            return VoteSigned(Vote.from_obj(obj["vote"]))
        if kind == "polka":
            _keys(obj, "locked", "prevotes", "round", "value_id")
            prevotes = obj["prevotes"]
            if not isinstance(obj["locked"], bool) or not _is_round(obj["round"]):
                raise StorageError("malformed quorum record in the write-ahead log")
            if not isinstance(prevotes, list) or not 1 <= len(prevotes) <= MAX_VALIDATORS:
                raise StorageError("malformed quorum record in the write-ahead log")
            return PolkaSeen(
                round=obj["round"],
                value_id=from_hex(obj["value_id"], HASH_BYTES),
                locked=obj["locked"],
                prevotes=tuple(Vote.from_obj(item) for item in prevotes),
            )
    except (ChainError, EncodingError) as exc:
        raise StorageError("malformed write-ahead log record") from exc
    raise StorageError("unknown write-ahead log record")


# -- the log and the sign guard --------------------------------------------------

_SIGN_DIGEST_TAG = "medivote/consensus/sign-digest"  # the tag of ``core.sign_digest``


def _sign_digest(tag: str, sign_bytes: bytes) -> bytes:
    """What ``core.sign_digest`` computes (``core`` imports this module, so it cannot be imported here)."""
    return tagged_hash(_SIGN_DIGEST_TAG, tag.encode("utf-8"), sign_bytes)


def signed_slots(
    records: Iterable[WalRecord], chain_id: str, height: int, validator: bytes
) -> tuple[SignRecord, ...]:
    """What ``validator`` signed at ``height`` according to ``records``, as sign guard records in slot order.

    ``records`` is what :meth:`WriteAheadLog.begin` returned for
    ``(chain_id, height, validator)``.  A proposal header counts if the
    validator is its proposer, a vote if it is the validator's.  Signatures
    are not verified here (``ConsensusCore`` does that when it replays the
    log).  Raises :class:`StorageError` if a record of the validator is for
    another height, or if the log holds two different signatures for one slot.
    """
    found: dict[tuple[int, int], SignRecord] = {}
    order = {step: index for index, step in enumerate(STEPS)}
    try:
        for record in records:
            if isinstance(record, ProposalLogged) and record.header.proposer == validator:
                header = record.header
                at, round_, step = header.height, header.round, PROPOSE
                digest = _sign_digest(
                    SIG_TAG_PROPOSAL,
                    proposal_sign_bytes(chain_id, header.height, header.round, header.value_id, header.valid_round),
                )
            elif isinstance(record, VoteSigned) and record.vote.validator == validator:
                vote = record.vote
                at, round_, step = vote.height, vote.round, vote.type
                digest = _sign_digest(
                    SIG_TAG_VOTE, vote_sign_bytes(chain_id, vote.height, vote.round, vote.type, vote.value_id)
                )
            else:
                continue
            if at != height or step not in order:
                raise StorageError("the write-ahead log holds a signature for another height")
            slot = SignRecord(height=height, round=round_, step=step, digest=digest)
            earlier = found.setdefault((round_, order[step]), slot)
            if earlier.digest != digest:
                raise StorageError("the write-ahead log holds two signatures of ours for one slot")
    except ChainError as exc:  # sign bytes that cannot be built: not something this code logged
        raise StorageError("the write-ahead log holds a signature that makes no sense") from exc
    return tuple(found[key] for key in sorted(found))


def reconcile_sign_guard(
    guard: SignGuard, records: Iterable[WalRecord], chain_id: str, height: int, validator: bytes
) -> Optional[SignRecord]:
    """Bring a sign guard that is older than the log up to the log.  Call it before signing.

    The log holds every signature that was released; a guard file can be
    older (put back from a backup, lost and recreated).  The guard is raised
    to the last signed slot in ``records`` (:meth:`SignGuard.raise_to`): it
    is never lowered, so of guard and log the more restrictive wins.  If the
    guard's record is for a slot of this height for which the log holds
    another signature, :class:`StorageError` is raised: no crash explains
    that, and nothing should be signed until someone has looked.  Returns the
    guard's record afterwards.
    """
    if not isinstance(guard, SignGuard):
        raise StorageError("reconcile_sign_guard needs a SignGuard")
    slots = signed_slots(records, chain_id, height, validator)
    last = guard.last
    for slot in slots:
        if last is not None and last.position() == slot.position() and last.digest != slot.digest:
            raise StorageError("the sign guard and the write-ahead log disagree about a signed slot")
    if slots:
        newest = slots[-1]
        guard.raise_to(newest.height, newest.round, newest.step, newest.digest)
    return guard.last


@dataclass(frozen=True)
class _Header:
    chain_id: str
    height: int
    validator: bytes

    def to_obj(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "height": self.height,
            "kind": "open",
            "validator": to_hex(self.validator),
            "version": WAL_VERSION,
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "_Header":
        keys = {"chain_id", "height", "kind", "validator", "version"}
        if not isinstance(obj, dict) or set(obj) != keys or obj["kind"] != "open":
            raise StorageError("the write-ahead log does not start with a header")
        if isinstance(obj["version"], bool) or obj["version"] != WAL_VERSION:
            raise StorageError("unsupported write-ahead log version")
        try:
            validator = from_hex(obj["validator"], PUBLIC_KEY_BYTES)
        except EncodingError as exc:
            raise StorageError("malformed write-ahead log header") from exc
        header = cls(obj["chain_id"], obj["height"], validator)
        header.check()
        return header

    def check(self) -> None:
        if not isinstance(self.chain_id, str) or not self.chain_id:
            raise StorageError("a write-ahead log needs a chain id")
        if isinstance(self.height, bool) or not isinstance(self.height, int) or not 0 <= self.height <= MAX_SAFE_INT:
            raise StorageError("write-ahead log height out of range")
        if not isinstance(self.validator, bytes) or len(self.validator) != PUBLIC_KEY_BYTES:
            raise StorageError("a write-ahead log needs a validator key")


# -- the log -------------------------------------------------------------------


class WriteAheadLog:
    """An append-only, checksummed, fsynced log file.  See the module docstring."""

    def __init__(
        self, path: Union[str, "os.PathLike[str]"], *, max_value_bytes: int = DEFAULT_MAX_VALUE_BYTES
    ) -> None:
        self._fd: Optional[int] = None
        if isinstance(max_value_bytes, bool) or not isinstance(max_value_bytes, int) or max_value_bytes < 1:
            raise StorageError("max_value_bytes must be a positive integer")
        self._path = os.fspath(path)
        self._max_value_bytes = max_value_bytes
        self._max_line = _DIGEST_HEX + 1 + 2 * max_value_bytes + _RECORD_SLACK
        self._header: Optional[_Header] = None
        self._digest = _ZERO  # of the last good line
        self._size = 0  # bytes of good lines on disk
        self._loaded: Optional[list[WalRecord]] = None  # read at open, handed out by begin()
        self._failed = False
        self._open()

    # -- views -----------------------------------------------------------------

    @property
    def path(self) -> str:
        return self._path

    @property
    def closed(self) -> bool:
        return self._fd is None

    @property
    def height(self) -> Optional[int]:
        """The height the log holds records for, or ``None`` if it is empty."""
        return None if self._header is None else self._header.height

    # -- life cycle ----------------------------------------------------------------

    def _open(self) -> None:
        flags = os.O_RDWR | os.O_CREAT | os.O_APPEND
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(self._path, flags, 0o600)
        except OSError as exc:
            raise StorageError("the write-ahead log cannot be opened") from exc
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise StorageError("the write-ahead log is not a regular file")
            if fcntl is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except OSError as exc:
                    raise StorageError("the write-ahead log is in use (is it open twice?)") from exc
            self._fd = fd
            self._loaded = self._load()
            self._sync_directory()
        except BaseException:
            self._fd = None
            os.close(fd)
            raise

    def close(self) -> None:
        """Release the file (and its lock).  Closing twice is harmless."""
        fd, self._fd = self._fd, None
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass

    def __del__(self) -> None:
        self.close()

    def _sync_directory(self) -> None:
        try:
            dir_fd = os.open(os.path.dirname(os.path.abspath(self._path)), os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError as exc:
            raise StorageError("the write-ahead log directory cannot be synced") from exc

    # -- reading ---------------------------------------------------------------------

    def _read_all(self, fd: int) -> bytes:
        chunks: list[bytes] = []
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            while True:
                chunk = os.read(fd, _READ_CHUNK)
                if not chunk:
                    return b"".join(chunks)
                chunks.append(chunk)
        except OSError as exc:
            raise StorageError("the write-ahead log cannot be read") from exc

    def _decode_line(self, line: bytes, previous: bytes) -> tuple[Any, bytes]:
        if len(line) > self._max_line:
            raise StorageError("a write-ahead log record is too long")
        if len(line) <= _DIGEST_HEX or line[_DIGEST_HEX : _DIGEST_HEX + 1] != b" ":
            raise StorageError("a write-ahead log record is malformed")
        payload = line[_DIGEST_HEX + 1 :]
        digest = tagged_hash(_TAG, previous, payload)
        if line[:_DIGEST_HEX] != to_hex(digest).encode("ascii"):
            raise StorageError("a write-ahead log record fails its checksum")
        try:
            return canonical_loads(payload, self._max_line), digest
        except EncodingError as exc:
            raise StorageError("a write-ahead log record is not canonical") from exc

    def _check_torn(self, fragment: bytes) -> None:
        """``fragment`` has no newline: accept it only as the start of an unfinished line."""
        if len(fragment) > self._max_line:
            raise StorageError("the write-ahead log ends in something that is not a torn record")
        written = fragment.rstrip(b"\x00")  # a file that grew before its data arrived reads as zeros
        head = written[:_DIGEST_HEX]
        if not _HEX.issuperset(head) or (len(written) > _DIGEST_HEX and written[_DIGEST_HEX : _DIGEST_HEX + 1] != b" "):
            raise StorageError("the write-ahead log ends in something that is not a torn record")
        if len(written.translate(None, _CONTROL)) != len(written):
            # canonical JSON escapes control characters, so no line ever contains one
            raise StorageError("the write-ahead log ends in something that is not a torn record")

    @staticmethod
    def _check_newline_not_damaged(fragment: bytes, previous: bytes) -> None:
        """Refuse a whole record that is followed by one byte that is not its newline.

        After the last byte of a record only a newline is ever written, so a
        crash cannot leave that behind: the newline of a record that was on
        disk (and acted on) has been damaged, and dropping the record as
        "torn" would silently lose it.  A newline that reads as a zero byte
        cannot be told from a file that grew before its data arrived and is
        still treated as torn.
        """
        written = fragment.rstrip(b"\x00")
        payload = written[_DIGEST_HEX + 1 : -1]
        if len(written) > _DIGEST_HEX + 2 and written[:_DIGEST_HEX] == to_hex(
            tagged_hash(_TAG, previous, payload)
        ).encode("ascii"):
            raise StorageError("the write-ahead log ends in a record whose final newline is damaged")

    def _load(self) -> list[WalRecord]:
        assert self._fd is not None
        data = self._read_all(self._fd)
        header: Optional[_Header] = None
        records: list[WalRecord] = []
        digest, offset = _ZERO, 0
        while offset < len(data):
            end = data.find(b"\n", offset)
            if end < 0:
                self._check_torn(data[offset:])
                self._check_newline_not_damaged(data[offset:], digest)
                break
            obj, digest = self._decode_line(data[offset:end], digest)
            if offset == 0:
                header = _Header.from_obj(obj)
            else:
                records.append(record_from_obj(obj, self._max_value_bytes))
            offset = end + 1
        if offset < len(data):
            try:  # cut the torn record off, so that the next append starts on a clean line
                os.ftruncate(self._fd, offset)
                os.fsync(self._fd)
            except OSError as exc:
                raise StorageError("the write-ahead log cannot be repaired") from exc
        self._header, self._digest, self._size, self._failed = header, digest, offset, False
        return records

    # -- writing ---------------------------------------------------------------------

    def _write(self, payloads: list[bytes]) -> None:
        """Append one line per payload, durably, or raise and leave the log as it was."""
        assert self._fd is not None
        digest = self._digest
        lines = []
        for payload in payloads:
            if _DIGEST_HEX + 1 + len(payload) > self._max_line:
                raise StorageError("a write-ahead log record is too long")
            digest = tagged_hash(_TAG, digest, payload)
            lines.append(to_hex(digest).encode("ascii") + b" " + payload + b"\n")
        data = b"".join(lines)
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(self._fd, view) :]
            os.fsync(self._fd)
        except OSError as exc:
            self._failed = True
            try:  # best effort: do not leave half a batch behind
                os.ftruncate(self._fd, self._size)
                os.fsync(self._fd)
            except OSError:
                pass
            raise StorageError("the write-ahead log could not be written") from exc
        self._digest = digest
        self._size += len(data)

    def _reset(self, header: _Header) -> None:
        assert self._fd is not None
        try:
            os.ftruncate(self._fd, 0)
            os.fsync(self._fd)
        except OSError as exc:
            self._failed = True
            raise StorageError("the write-ahead log could not be emptied") from exc
        self._header, self._digest, self._size, self._failed = None, _ZERO, 0, False
        self._write([canonical_bytes(header.to_obj())])
        self._header = header

    def begin(self, chain_id: str, height: int, validator: bytes) -> tuple[WalRecord, ...]:
        """Bind the log to ``(chain_id, height, validator)`` and return its records.

        An empty log, or one from an earlier height of the same chain and
        validator, is started afresh and ``()`` is returned.  A log for exactly
        this height returns everything recorded so far.  Anything else raises
        :class:`StorageError` and changes nothing.
        """
        if self._fd is None:
            raise StorageError("the write-ahead log is closed")
        wanted = _Header(chain_id, height, validator)
        wanted.check()
        records, self._loaded = self._loaded, None
        if records is None:
            records = self._load()  # begun before: read what is on disk now
        have = self._header
        if have is None:  # an empty file (the first line of any other is its header)
            self._reset(wanted)
            return ()
        if (have.chain_id, have.validator) != (wanted.chain_id, wanted.validator):
            raise StorageError("the write-ahead log belongs to another chain or validator")
        if have.height > height:
            raise StorageError("the write-ahead log is from a later height")
        if have.height < height:
            self._reset(wanted)
            return ()
        return tuple(records)

    def append(self, *records: WalRecord) -> None:
        """Write ``records`` and return once they are on disk.

        Raises :class:`StorageError` if that is not certain.  After a failed
        write the log accepts nothing more until :meth:`begin` is called
        again (which reads back what really is on disk).
        """
        if self._fd is None:
            raise StorageError("the write-ahead log is closed")
        if self._header is None or self._loaded is not None:
            raise StorageError("the write-ahead log has not been begun")
        if self._failed:
            raise StorageError("the write-ahead log failed earlier")
        if not records:
            return
        try:
            payloads = [canonical_bytes(record_to_obj(record)) for record in records]
        except EncodingError as exc:
            raise StorageError("a record cannot be encoded for the write-ahead log") from exc
        self._write(payloads)
