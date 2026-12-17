"""Replication, verification, retention and safe restore of backups.

:class:`BackupManager` turns one directory into one archive
(``medivote.backup.archive``), stores a copy at every destination
(``medivote.backup.destinations``), and never believes a destination:

* after every write the copy is read back and fully verified;
* a listing is only a list of names: a copy counts as a backup once it
  verifies under the backup key and a trusted signer, **and** its name is the
  one its own signed header implies, so storage cannot pass an old archive
  off as a new one by renaming it;
* a restore takes the newest backup that has a verifying copy, tries every
  destination, and puts nothing at the target until the archive has been
  verified, extracted, read back and accepted by ``post_restore_check``; a
  backup the check rejects is dropped and the next older one is tried;
* pruning only counts and only deletes backups it could verify.  Objects it
  cannot verify are left alone and never used up a retention slot, so a
  wrong key, a broken disk or planted files can never make it delete good
  backups, and the newest verified backup is always kept.  Retention is
  applied twice, to all verified backups and to those that have the
  required number of verified copies, and whatever either run keeps is
  kept: a new backup that reached only one destination never expires an
  older one that is properly replicated.

What a destination can and cannot do
------------------------------------
A destination (or whoever controls it) chooses which objects it lists, what
bytes it returns, and whether it really stores or deletes anything.  It
cannot read a backup, alter one, or make one: every decision here rests on
archives that verify under the backup key and a trusted signature, and on
the creation time in the signed header, never on a listing, an object name
or a storage timestamp.  That leaves it three things, none of which this
class can prevent:

* *Withholding.*  It can hide or damage the newer backups so that an older
  genuine one is the newest that verifies.  ``restore`` then restores that
  older backup and reports the failed copies; a caller that knows how far
  the data had got must check that itself in ``post_restore_check``
  (``medivote.backup.chain.restore_node`` has ``min_height`` for this).
* *Lying consistently.*  A destination that stores nothing but answers the
  read-back correctly (from a cache, say) is counted as a verified copy at
  backup time.  Only a later ``verify_all`` from a different vantage point,
  or a restore, shows it.  This is why ``min_copies`` is at least two.
* *Size.*  Nothing bounds how many bytes a destination returns for one
  object, so it can fill the working directory.

Times are the *creator's*: a backup made while the node's clock was wrong
keeps the wrong time for good.  One stamped far in the future stays "the
newest" until an operator deletes it by hand.

Restoring next to hostile neighbours
------------------------------------
``restore`` opens the parent of the destination once and works relative to
that descriptor: the staging directory and the tree in it are held open
from the moment they are made, fetched copies are kept in the manager's own
working directory, and the final rename is checked to have put the very
directory that was written at the destination.  A staging directory that
is swapped for a link therefore fails the restore instead of redirecting
it.  ``post_restore_check`` necessarily receives a *path*; the staging
directory is confirmed to be the right one immediately before and after
the call, which catches a swap but not one that is undone again while the
check runs.  As with ``extract_archive``, someone who can rename entries in
the parent directory can still replace the destination after the restore
has returned, so restore into a directory only the operator can write to.

Object names sort by time:
``medivote-<UTC yyyymmddThhmmssZ>-<first 8 hex of the archive id>.mvbak``.

Retention (:class:`RetentionPolicy`) keeps the union of: the ``keep_last``
newest backups (at least one); the newest backup of each of the
``keep_daily`` most recent UTC days that have a backup; and the newest of
each of the ``keep_weekly`` most recent weeks (Monday to Sunday, UTC) that
have one.  Buckets are counted over days and weeks that *have* backups, not
over the calendar, so a node that was switched off for a month does not lose
its history the first time it prunes.

The clock returns Unix time in **integer milliseconds**.

Not safe for concurrent use: run one backup, prune or restore at a time.
Every listing verifies every copy, which reads each archive in full.
"""

from __future__ import annotations

import errno
import os
import re
import secrets
import shutil
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Iterator, Sequence, Union

from ..crypto.sigs import SigningKey
from ..errors import BackupError
from .archive import (
    _DIR_OPEN,
    _DIR_OPEN_NOFOLLOW,
    KEY_BYTES,
    MAX_CREATED_MS,
    ArchiveInfo,
    _check_destination_at,
    _check_trusted,
    _discard_private_dir,
    _is_same_directory,
    _make_private_dir,
    _move_into_place,
    _open_archive,
    _remove_contents,
    _verify_open_archive,
    _write_tree,
    check_restore_destination,
    create_archive,
    verify_archive,
)
from .destinations import Destination, is_valid_object_name

PathArg = Union[str, "os.PathLike[str]"]

ARCHIVE_SUFFIX = ".mvbak"
DEFAULT_MIN_COPIES = 2
_OBJECT_NAME = re.compile(r"medivote-(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z-[0-9a-f]{8}\.mvbak")
_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_MS_PER_DAY = 86_400_000
_STAGING_PREFIX = ".medivote-restore-"  # fixed and short: the destination's own name may be 255 bytes
_TREE = "tree"


def system_clock_ms() -> int:
    """Unix time in whole milliseconds."""
    return time.time_ns() // 1_000_000


def archive_object_name(info: ArchiveInfo) -> str:
    """The object name under which an archive is stored: sorts by creation time."""
    moment = _EPOCH + timedelta(seconds=info.created_ms // 1000)
    stamp = (
        f"{moment.year:04d}{moment.month:02d}{moment.day:02d}"
        f"T{moment.hour:02d}{moment.minute:02d}{moment.second:02d}Z"
    )
    return f"medivote-{stamp}-{info.archive_id[:4].hex()}{ARCHIVE_SUFFIX}"


def _name_time_ms(name: object) -> int | None:
    """The time an object name claims, or ``None`` if it is not a backup object name."""
    if not isinstance(name, str) or not is_valid_object_name(name):
        return None
    match = _OBJECT_NAME.fullmatch(name)
    if match is None:
        return None
    year, month, day, hour, minute, second = (int(part) for part in match.groups())
    try:
        moment = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
    except ValueError:
        return None
    millis = (moment - _EPOCH) // timedelta(milliseconds=1)
    return millis if 0 <= millis <= MAX_CREATED_MS else None


#: Errors that only a write can give: the place being written to is full, over a limit or read-only.
_LOCAL_WRITE_ERRNOS = frozenset(
    number
    for number in (errno.ENOSPC, errno.EFBIG, errno.EROFS, getattr(errno, "EDQUOT", None))
    if number is not None
)


def _local_write_error(exc: BaseException) -> OSError | None:
    """The ``OSError`` behind ``exc`` that says this machine could not *write*, if there is one.

    A restore only ever writes locally (the working directory and the
    staging directory next to the destination); backup storage is only read.
    So a full disk, a quota, a file size limit or a read-only file system is
    never the fault of a backup copy, and no other copy would do better.
    """
    current: BaseException | None = exc
    for _ in range(8):
        if current is None:
            return None
        if isinstance(current, OSError) and current.errno in _LOCAL_WRITE_ERRNOS:
            return current
        current = current.__cause__ or current.__context__
    return None


def _describe(exc: BaseException) -> str:
    return str(exc) if isinstance(exc, BackupError) else f"{type(exc).__name__}: {exc}"


@dataclass(frozen=True)
class RetentionPolicy:
    """How many backups :meth:`BackupManager.prune` keeps.  ``keep_last`` below 1 is treated as 1."""

    keep_last: int = 7
    keep_daily: int = 7
    keep_weekly: int = 4

    def __post_init__(self) -> None:
        for value in (self.keep_last, self.keep_daily, self.keep_weekly):
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise BackupError("retention counts must be non-negative integers")


def select_kept(backups: Sequence[tuple[str, int]], policy: RetentionPolicy) -> set[str]:
    """Names to keep among ``(object name, created_ms)`` pairs of verified backups."""
    ordered = sorted(backups, key=lambda item: (item[1], item[0]), reverse=True)  # newest first
    keep = {name for name, _ in ordered[: max(1, policy.keep_last)]}
    days: set[int] = set()
    weeks: set[int] = set()
    for name, created_ms in ordered:
        day = created_ms // _MS_PER_DAY
        week = (day + 3) // 7  # 1970-01-01 was a Thursday; weeks run Monday to Sunday
        if day not in days and len(days) < policy.keep_daily:
            days.add(day)
            keep.add(name)
        if week not in weeks and len(weeks) < policy.keep_weekly:
            weeks.add(week)
            keep.add(name)
    return keep


@dataclass(frozen=True)
class CopyStatus:
    """One copy of one archive at one destination, and whether it verified.

    ``object_name`` is empty when the destination itself could not be listed.
    """

    destination: str
    object_name: str
    ok: bool
    error: str = ""
    info: ArchiveInfo | None = None


@dataclass(frozen=True)
class BackupReport:
    object_name: str
    info: ArchiveInfo
    copies: tuple[CopyStatus, ...]
    required_copies: int

    @property
    def verified_copies(self) -> int:
        return sum(1 for copy in self.copies if copy.ok)

    @property
    def failures(self) -> tuple[CopyStatus, ...]:
        return tuple(copy for copy in self.copies if not copy.ok)

    @property
    def ok(self) -> bool:
        return self.verified_copies >= self.required_copies


@dataclass(frozen=True)
class BackupRecord:
    """One backup and its copies.  ``info`` is ``None`` when no copy verifies.

    ``created_ms`` comes from the signed header when a copy verifies and is
    otherwise only what the object name claims.
    """

    object_name: str
    created_ms: int
    info: ArchiveInfo | None
    copies: tuple[CopyStatus, ...]

    @property
    def verified(self) -> bool:
        return self.info is not None

    @property
    def verified_destinations(self) -> tuple[str, ...]:
        return tuple(copy.destination for copy in self.copies if copy.ok)


@dataclass(frozen=True)
class RestoreReport:
    """What was restored, from where, and every copy or backup that was passed over on the way.

    If ``failures`` is not empty and names a backup newer than
    ``object_name``, an *older* backup was restored: look at why.
    """

    object_name: str
    destination: str
    info: ArchiveInfo
    dest_dir: Path
    failures: tuple[CopyStatus, ...]


class BackupFailed(BackupError):
    """Fewer verified copies were written than required.  ``report`` says what happened where."""

    def __init__(self, report: BackupReport) -> None:
        details = "; ".join(f"{copy.destination}: {copy.error}" for copy in report.failures)
        super().__init__(
            f"backup {report.object_name}: only {report.verified_copies} of "
            f"{report.required_copies} required verified copies were written ({details})"
        )
        self.report = report


class PruneFailed(BackupError):
    """Some expired copies could not be deleted.  ``deleted`` lists the backups that are fully gone."""

    def __init__(self, deleted: list[str], failures: list[CopyStatus]) -> None:
        details = "; ".join(f"{copy.destination}/{copy.object_name}: {copy.error}" for copy in failures)
        super().__init__(f"could not delete every expired backup copy ({details})")
        self.deleted = deleted
        self.failures = failures


class BackupManager:
    """Backs a directory up to several destinations and restores it from whichever still verifies."""

    def __init__(
        self,
        *,
        destinations: Sequence[Destination],
        key: bytes,
        signer: SigningKey,
        trusted_signers: Sequence[bytes],
        retention: RetentionPolicy = RetentionPolicy(),
        clock: Callable[[], int] = system_clock_ms,
        min_copies: int = DEFAULT_MIN_COPIES,
        work_dir: PathArg | None = None,
    ) -> None:
        self._destinations = tuple(destinations)
        if not self._destinations:
            raise BackupError("at least one destination is required")
        names = [getattr(destination, "name", None) for destination in self._destinations]
        if any(not isinstance(name, str) or not name for name in names) or len(set(names)) != len(names):
            raise BackupError("destinations need distinct, non-empty names")
        if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_BYTES:
            raise BackupError("the backup key must be exactly 32 bytes")
        if not isinstance(signer, SigningKey):
            raise BackupError("signer must be a SigningKey")
        trusted = _check_trusted(trusted_signers)
        if signer.public_key not in trusted:
            raise BackupError("the signer's own public key must be one of the trusted signers")
        if not isinstance(retention, RetentionPolicy):
            raise BackupError("retention must be a RetentionPolicy")
        if isinstance(min_copies, bool) or not isinstance(min_copies, int) or min_copies < 1:
            raise BackupError("min_copies must be a positive integer")
        if not callable(clock):
            raise BackupError("clock must be callable")
        self._key = bytes(key)
        self._signer = signer
        self._trusted = tuple(sorted(trusted))
        self._retention = retention
        self._clock = clock
        self._required = min(min_copies, len(self._destinations))
        self._work_dir = None if work_dir is None else os.fspath(work_dir)

    @property
    def required_copies(self) -> int:
        """Verified copies a backup needs: ``min_copies`` capped at the number of destinations."""
        return self._required

    @property
    def work_dir(self) -> str | None:
        """Where archive files in transit are kept; ``None`` means the system temporary directory."""
        return self._work_dir

    # -- internals -----------------------------------------------------------

    @contextmanager
    def _scratch(self) -> Iterator[str]:
        """A private directory for archive files in transit (they are encrypted)."""
        try:
            path = tempfile.mkdtemp(prefix="medivote-backup-", dir=self._work_dir)
        except OSError as exc:
            raise BackupError(f"could not create a working directory: {exc}") from exc
        try:
            yield path
        finally:
            shutil.rmtree(path, ignore_errors=True)

    def _check_copy(self, destination: Destination, name: str, scratch: str) -> CopyStatus:
        """Fetch one copy and verify it completely, including that its name is the one it signed for."""
        local = os.path.join(scratch, f"copy-{secrets.token_hex(8)}{ARCHIVE_SUFFIX}")
        try:
            destination.get(name, local)
            info = verify_archive(local, key=self._key, trusted_signers=self._trusted)
            if archive_object_name(info) != name:
                raise BackupError("the object name does not match the signed archive stored under it")
            return CopyStatus(destination.name, name, True, "", info)
        except Exception as exc:  # a destination must never stop the others
            return CopyStatus(destination.name, name, False, _describe(exc), None)
        finally:
            try:
                os.unlink(local)
            except OSError:
                pass

    def _store_copy(
        self, destination: Destination, name: str, archive_path: str, info: ArchiveInfo, scratch: str
    ) -> CopyStatus:
        try:
            destination.put(name, archive_path)
        except Exception as exc:
            return CopyStatus(destination.name, name, False, f"write failed: {_describe(exc)}", None)
        status = self._check_copy(destination, name, scratch)
        if status.ok and status.info != info:
            status = replace(status, ok=False, error="a different archive was read back", info=None)
        if not status.ok:
            status = replace(status, error=f"read-back verification failed: {status.error}")
            try:  # do not leave a copy behind that is known to be bad
                destination.delete(name)
            except Exception:
                pass
        return status

    def _survey(self) -> tuple[list[BackupRecord], list[CopyStatus]]:
        """Verify every copy everywhere.  Returns records newest first, and destinations that failed to list."""
        copies: dict[str, list[CopyStatus]] = {}
        problems: list[CopyStatus] = []
        with self._scratch() as scratch:
            for destination in self._destinations:
                try:
                    names = sorted({name for name in destination.list() if _name_time_ms(name) is not None})
                except Exception as exc:
                    problems.append(
                        CopyStatus(destination.name, "", False, f"could not list: {_describe(exc)}", None)
                    )
                    continue
                for name in names:
                    copies.setdefault(name, []).append(self._check_copy(destination, name, scratch))
        if len(problems) == len(self._destinations):
            details = "; ".join(f"{problem.destination}: {problem.error}" for problem in problems)
            raise BackupError(f"no destination could be listed ({details})")
        records = []
        for name, statuses in copies.items():
            info = next((status.info for status in statuses if status.ok), None)
            claimed = _name_time_ms(name)
            created_ms = info.created_ms if info is not None else (claimed or 0)
            records.append(BackupRecord(name, created_ms, info, tuple(statuses)))
        records.sort(key=lambda record: (record.created_ms, record.object_name), reverse=True)
        return records, problems

    def _now_ms(self) -> int:
        now = self._clock()
        if isinstance(now, bool) or not isinstance(now, int) or not 0 <= now <= MAX_CREATED_MS:
            raise BackupError("the clock must return Unix time in integer milliseconds")
        return now

    # -- operations ----------------------------------------------------------

    def backup(self, source_dir: PathArg, label: str = "") -> BackupReport:
        """Archive ``source_dir`` once and store a verified copy at every destination.

        Returns the report when at least :attr:`required_copies` copies were
        written and verified.  Otherwise raises :class:`BackupFailed`, whose
        ``report`` has the same detail; copies that did verify are left in
        place.  One destination failing never stops the others.
        """
        created_ms = self._now_ms()
        with self._scratch() as scratch:
            archive_path = os.path.join(scratch, "new" + ARCHIVE_SUFFIX)
            info = create_archive(
                source_dir,
                archive_path,
                key=self._key,
                signer=self._signer,
                label=label,
                created_ms=created_ms,
            )
            name = archive_object_name(info)
            copies = tuple(
                self._store_copy(destination, name, archive_path, info, scratch)
                for destination in self._destinations
            )
        report = BackupReport(name, info, copies, self._required)
        if not report.ok:
            raise BackupFailed(report)
        return report

    def list_backups(self) -> list[BackupRecord]:
        """Every backup found at any destination, newest first, with the status of each copy.

        Each copy is fetched and fully verified, so this reads every archive.
        A destination that cannot be listed is skipped (``verify_all``
        reports it); if none can be listed, :class:`BackupError` is raised.
        """
        return self._survey()[0]

    def verify_all(self) -> list[CopyStatus]:
        """Full cryptographic verification of every copy at every destination.

        A destination that cannot be listed appears as a failed status with
        an empty ``object_name``.
        """
        records, problems = self._survey()
        return [copy for record in records for copy in record.copies] + problems

    def _holders(self, archive_name: str | None, failures: list[CopyStatus]) -> dict[str, list[Destination]]:
        """Which destinations claim to hold which backup.  Claims only: nothing is believed yet."""
        holders: dict[str, list[Destination]] = {}
        for destination in self._destinations:
            if archive_name is not None:
                holders.setdefault(archive_name, []).append(destination)
                continue
            try:
                names = {name for name in destination.list() if _name_time_ms(name) is not None}
            except Exception as exc:
                failures.append(CopyStatus(destination.name, "", False, f"could not list: {_describe(exc)}", None))
                continue
            for name in names:
                holders.setdefault(name, []).append(destination)
        return holders

    @staticmethod
    def _drop_tree(staging_fd: int, tree_fd: int) -> None:
        """Remove a staged tree again.  Closes ``tree_fd``."""
        if tree_fd >= 0:
            _remove_contents(tree_fd)
            os.close(tree_fd)
        try:
            os.rmdir(_TREE, dir_fd=staging_fd)
        except OSError:
            pass

    def _stage(
        self, destination: Destination, name: str, scratch: str, staging_fd: int, tree: str
    ) -> tuple[ArchiveInfo, int]:
        """Fetch one copy, verify it completely, and only then write its tree into the staging directory.

        Returns the signed header information and an open descriptor of the
        staged tree.  On any failure nothing is left in the staging directory.
        The copy is fetched into ``scratch`` under a name of its own, so that
        whatever one destination leaves there cannot get in the way of the next.
        """
        local = os.path.join(scratch, f"restore-{secrets.token_hex(8)}{ARCHIVE_SUFFIX}")
        tree_fd = -1
        made = False
        try:
            destination.get(name, local)
            with _open_archive(local) as handle:
                scan = _verify_open_archive(handle, self._key, frozenset(self._trusted))
                info = scan.header.info()
                if archive_object_name(info) != name:
                    raise BackupError("the object name does not match the signed archive stored under it")
                os.mkdir(_TREE, 0o700, dir_fd=staging_fd)
                made = True
                tree_fd = os.open(_TREE, _DIR_OPEN_NOFOLLOW, dir_fd=staging_fd)
                _write_tree(handle, scan, self._key, tree, tree_fd)
            return info, tree_fd
        except BaseException:
            if made:
                self._drop_tree(staging_fd, tree_fd)
            raise
        finally:
            try:
                os.unlink(local)
            except OSError:  # nothing was fetched, or the destination left something that is not a file
                shutil.rmtree(local, ignore_errors=True)

    def restore(
        self,
        dest_dir: PathArg,
        *,
        archive_name: str | None = None,
        post_restore_check: Callable[[Path], None] | None = None,
    ) -> RestoreReport:
        """Restore the newest backup that verifies (or the named one) to ``dest_dir``.

        ``dest_dir`` must be absent or empty.  Candidates are tried newest
        first, each at every destination that has it, until one verifies and
        extracts; every copy that failed on the way is in the report.  The
        tree is staged next to ``dest_dir``; ``post_restore_check`` is called
        with the staged directory and the tree is moved into place only if
        it returns.

        If ``post_restore_check`` raises (any ``Exception``), that backup is
        rejected: its other copies are the same signed content and are not
        tried, and the next older backup is.  The rejection is in the
        report's ``failures``.  When nothing can be restored
        :class:`BackupError` is raised and nothing is left at ``dest_dir``;
        if the check rejected a backup, the error says so and its cause is
        the exception the check raised for the newest one.  A named backup
        has no fallback.
        """
        dest = os.path.abspath(os.fspath(dest_dir))
        parent, base = os.path.split(dest)
        if archive_name is not None and _name_time_ms(archive_name) is None:
            raise BackupError(f"not a backup object name: {archive_name!r}")
        failures: list[CopyStatus] = []
        rejections: list[tuple[str, BaseException]] = []
        parent_fd = staging_fd = tree_fd = -1
        staging_name: str | None = None
        try:
            check_restore_destination(dest)
            parent_fd = os.open(parent, _DIR_OPEN)
            _check_destination_at(parent_fd, base, dest)
            holders = self._holders(archive_name, failures)
            staging_name, staging_fd = _make_private_dir(parent_fd, parent, _STAGING_PREFIX)
            tree = os.path.join(parent, staging_name, _TREE)

            def staging_is_ours() -> None:
                assert staging_name is not None
                if not (
                    _is_same_directory(parent_fd, staging_name, staging_fd)
                    and _is_same_directory(staging_fd, _TREE, tree_fd)
                ):
                    raise BackupError(
                        "the staging directory was replaced while restoring; nothing was put in place "
                        "(can someone else write to the parent of the destination?)"
                    )

            with self._scratch() as scratch:
                for name in sorted(holders, reverse=True):  # names sort by time: newest first
                    unwritable: list[tuple[str, OSError, Exception]] = []
                    rejected = False
                    for destination in holders[name]:
                        try:
                            info, tree_fd = self._stage(destination, name, scratch, staging_fd, tree)
                        except Exception as exc:
                            full = _local_write_error(exc)
                            if full is not None:
                                unwritable.append((destination.name, full, exc))
                            failures.append(CopyStatus(destination.name, name, False, _describe(exc), None))
                            continue  # another destination's copy of the same backup may do (and fit)
                        if post_restore_check is not None:
                            staging_is_ours()
                            try:
                                post_restore_check(Path(tree))
                            except Exception as exc:
                                rejections.append((name, exc))
                                failures.append(
                                    CopyStatus(
                                        destination.name,
                                        name,
                                        False,
                                        f"post-restore check rejected it: {_describe(exc)}",
                                        None,
                                    )
                                )
                                self._drop_tree(staging_fd, tree_fd)
                                tree_fd = -1
                                rejected = True
                                break  # every copy of this backup has the same signed content
                            staging_is_ours()
                        _move_into_place(staging_fd, _TREE, parent_fd, base, tree_fd, dest)
                        return RestoreReport(name, destination.name, info, Path(dest), tuple(failures))
                    if unwritable and not rejected:
                        # No copy of this backup could be restored, and for at least one that was
                        # because this machine could not write, not because the copy is bad.  Going
                        # on to an older backup (smaller, so it might fit) would hand back an older
                        # state of the data because a disk is full.
                        where = ", ".join(sorted({destination_name for destination_name, _, _ in unwritable}))
                        first = unwritable[0]
                        raise BackupError(
                            f"could not write while restoring {name} from {where} "
                            f"({first[1].strerror or first[1]}): the working directory or the directory the "
                            "restore goes into is full, over a limit or read-only.  No older backup was tried "
                            "(a full disk must not hand back an older state), and nothing was put in place.  "
                            "Make room and run it again; if that copy is far larger than your backups are, it "
                            "is not one of yours: leave that source out"
                        ) from first[2]
            details = "; ".join(
                f"{failure.destination}/{failure.object_name or '*'}: {failure.error}" for failure in failures
            )
            if rejections:
                name, cause = rejections[0]
                message = f"post-restore check rejected {name}: {_describe(cause)}"
                if len(holders) > 1:
                    message += f"; no other backup could be restored either ({details})"
                raise BackupError(message) from cause
            raise BackupError(f"no backup copy could be verified and restored ({details or 'none found'})")
        except OSError as exc:
            raise BackupError(f"could not restore to {dest!r}: {exc}") from exc
        finally:
            if tree_fd >= 0:
                os.close(tree_fd)
            if staging_fd >= 0:
                assert staging_name is not None
                _discard_private_dir(parent_fd, staging_name, staging_fd)
                os.close(staging_fd)
            if parent_fd >= 0:
                os.close(parent_fd)

    def prune(self) -> list[str]:
        """Delete expired backups everywhere; returns the object names that are gone.

        Only backups with a verifying copy are counted or deleted, and the
        newest of them is always kept.  The policy is applied to all verified
        backups and, separately, to those with at least
        :attr:`required_copies` verified copies; a backup is deleted only if
        both runs let it go.  Every deletion is attempted; if some fail,
        :class:`PruneFailed` is raised afterwards carrying what was deleted
        and what was not.
        """
        records, _ = self._survey()
        verified = [record for record in records if record.info is not None]  # newest first
        if not verified:
            return []
        keep = select_kept([(record.object_name, record.created_ms) for record in verified], self._retention)
        replicated = [
            (record.object_name, record.created_ms)
            for record in verified
            if len(record.verified_destinations) >= self._required
        ]
        if replicated:
            keep |= select_kept(replicated, self._retention)
        keep.add(verified[0].object_name)
        by_name = {destination.name: destination for destination in self._destinations}
        deleted: list[str] = []
        failures: list[CopyStatus] = []
        for record in reversed(verified):  # oldest first
            if record.object_name in keep:
                continue
            complete = True
            for copy in record.copies:
                try:
                    by_name[copy.destination].delete(record.object_name)
                except Exception as exc:
                    complete = False
                    failures.append(
                        CopyStatus(
                            copy.destination, record.object_name, False, f"delete failed: {_describe(exc)}", None
                        )
                    )
            if complete:
                deleted.append(record.object_name)
        if failures:
            raise PruneFailed(deleted, failures)
        return deleted
