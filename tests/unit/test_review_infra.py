"""Independent security review of the durability and recovery code.

Covers the consensus write-ahead log, the sign guard (with its lock and the
restore marker), misbehaviour evidence, and the node backup and restore.
Every file lives under pytest's ``tmp_path``.
"""
import errno
import os
import random
import shutil
import stat

import pytest

from medivote.backup import chain as backup_chain
from medivote.backup.chain import (
    BLOCK_STORE_DIR,
    allow_signing_after_restore,
    backup_node,
    restore_marker,
    restore_node,
)
from medivote.chain.commit import PRECOMMIT, PREVOTE
from medivote.chain.consensus import signguard as signguard_module
from medivote.chain.consensus import wal as wal_module
from medivote.chain.consensus.evidence import (
    KIND_DUPLICATE_PROPOSAL,
    KIND_DUPLICATE_VOTE,
    DuplicateProposalEvidence,
    DuplicateVoteEvidence,
    evidence_from_obj,
    evidence_to_obj,
    offence,
    verify_evidence,
)
from medivote.chain.consensus.messages import PROPOSE, ProposalHeader, Vote, sign_proposal, sign_vote
from medivote.chain.consensus.signguard import (
    RESTORE_MARKER_FILE,
    RestoreMarker,
    SignGuard,
    SignRecord,
    read_restore_marker,
    write_restore_marker,
)
from medivote.chain.consensus.wal import RoundEntered, UnknownLock, VoteSigned, WriteAheadLog
from medivote.chain.validators import Validator, ValidatorSet
from medivote.codec import canonical_bytes, canonical_loads
from medivote.crypto.sigs import SigningKey
from medivote.errors import BackupError, ConsensusError, StorageError

from .test_backup_chain import Node, chain, net, system_temp_under_tmp_path  # noqa: F401  (fixtures)

CHAIN = "review-chain"
KEY = SigningKey(b"\x11" * 32)
OTHER = SigningKey(b"\x12" * 32)
THIRD = SigningKey(b"\x13" * 32)
ID_A, ID_B = b"\xaa" * 32, b"\xbb" * 32
D1, D2 = b"\x01" * 32, b"\x02" * 32
HEIGHT = 9

needs_fork = pytest.mark.skipif(
    not hasattr(os, "fork") or signguard_module.fcntl is None, reason="needs fork and flock"
)


def names_in(directory):
    """What a test left in ``directory`` (the autouse fixture's own directory aside)."""
    return sorted(path.name for path in directory.iterdir() if path.name != "system-temp")


def in_child(action):
    """Run ``action`` in a forked process; return its exit status (0: it returned True)."""
    pid = os.fork()
    if pid == 0:  # the child: never return into pytest
        status = 3
        try:
            status = 0 if action() else 1
        except BaseException:
            status = 2
        finally:
            os._exit(status)
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])


# ==============================================================================
# 1. The write-ahead log
# ==============================================================================


def small_records():
    return [
        RoundEntered(0),
        VoteSigned(sign_vote(KEY, CHAIN, PREVOTE, HEIGHT, 0, ID_A)),
        UnknownLock(0),
        RoundEntered(1),
        VoteSigned(sign_vote(KEY, CHAIN, PREVOTE, HEIGHT, 1, None)),
    ]


def build_log(path, records, chain_id=CHAIN, height=HEIGHT, validator=KEY.public_key):
    log = WriteAheadLog(path)
    assert log.begin(chain_id, height, validator) == ()
    for record in records:
        log.append(record)
    log.close()
    return path.read_bytes()


def begin(path, chain_id=CHAIN, height=HEIGHT, validator=KEY.public_key):
    log = WriteAheadLog(path)
    try:
        return log.begin(chain_id, height, validator)
    finally:
        log.close()


def line_ends(data):
    return [index + 1 for index, byte in enumerate(data) if byte == 0x0A]


def test_wal_crash_at_every_byte_offset_leaves_exactly_the_complete_records(tmp_path):
    """Q1.  A crash can cut the file anywhere.  What comes back is exactly the records whose
    lines are complete: a prefix of what was appended, never anything else, and the log
    takes new records afterwards."""
    records = small_records()
    data = build_log(tmp_path / "full.wal", records)
    ends = line_ends(data)
    assert len(ends) == len(records) + 1  # the header and one line per record
    extra = VoteSigned(sign_vote(KEY, CHAIN, PRECOMMIT, HEIGHT, 1, None))
    for cut in range(len(data) + 1):
        path = tmp_path / "cut.wal"
        path.write_bytes(data[:cut])
        complete = sum(1 for end in ends if end <= cut)
        expected = tuple(records[: max(complete - 1, 0)])
        log = WriteAheadLog(path)
        assert log.begin(CHAIN, HEIGHT, KEY.public_key) == expected, cut
        if cut % 5 == 0 or cut in ends:
            log.append(extra)
            log.close()
            assert begin(path) == expected + (extra,), cut
        else:
            log.close()
        # nothing of the torn record is left behind
        assert path.read_bytes().endswith(b"\n")


def test_wal_corruption_of_any_byte_never_yields_a_record_that_was_not_appended(tmp_path):
    """Q1.  Every single-byte change either raises or returns a prefix of what was appended.

    It raises for every change but one.  Before the review a final newline that had turned
    into any printable byte made the last record (written, synced and acted on) disappear
    as "torn".  What is left: a final newline that reads as a zero byte cannot be told from
    a file that grew before its data arrived, and the last record is then dropped (the
    sign guard still knows the signature)."""
    records = small_records()
    data = build_log(tmp_path / "full.wal", records)
    path = tmp_path / "bad.wal"
    quiet = set()
    for offset in range(len(data)):
        for replacement in {data[offset] ^ 0x01, 0x00, 0x0A, 0x20, 0x7A, 0xFF} - {data[offset]}:
            path.write_bytes(data[:offset] + bytes([replacement]) + data[offset + 1 :])
            try:
                got = begin(path)
            except StorageError:
                continue
            assert got == tuple(records[: len(got)]), (offset, replacement)  # a prefix, nothing else
            quiet.add((offset, replacement))
            assert got == tuple(records[:-1]), (offset, replacement)
    assert quiet == {(len(data) - 1, 0x00)}


def test_wal_records_of_another_chain_height_or_validator_cannot_be_replayed(tmp_path):
    """Q1.  The header binds chain, height and validator, and the checksum chain binds every
    record to its header: neither a whole log nor single lines move to another log."""
    records = small_records()
    data = build_log(tmp_path / "ours.wal", records)
    path = tmp_path / "ours.wal"
    for arguments in (("other-chain", HEIGHT, KEY.public_key), (CHAIN, HEIGHT, OTHER.public_key), (CHAIN, HEIGHT - 1, KEY.public_key)):
        with pytest.raises(StorageError):
            begin(path, *arguments)
        assert path.read_bytes() == data  # refused and left alone
    # single record lines spliced into a log with another header fail the checksum chain
    lines = data.split(b"\n")[:-1]
    for name, arguments in (
        ("chain", ("other-chain", HEIGHT, KEY.public_key)),
        ("height", (CHAIN, HEIGHT + 1, KEY.public_key)),
        ("validator", (CHAIN, HEIGHT, OTHER.public_key)),
    ):
        target = tmp_path / f"{name}.wal"
        own = build_log(target, [], *arguments)
        for stolen in (lines[1:], lines[2:3]):
            target.write_bytes(own + b"\n".join(stolen) + b"\n")
            with pytest.raises(StorageError):
                begin(target, *arguments)
    # the same log at a later height is over: it is emptied, its records are not handed out
    assert begin(path, CHAIN, HEIGHT + 1, KEY.public_key) == ()
    assert begin(path, CHAIN, HEIGHT + 1, KEY.public_key) == ()


def test_wal_full_disk_reports_failure_and_reopens_to_a_prefix(tmp_path, monkeypatch):
    """Q1.  The disk fills in the middle of a batch and the cleanup fails as well.  The append
    is reported as failed, nothing more is accepted, and reopening gives the records that
    were acknowledged plus at most whole records of the failed batch, in order."""
    acked = small_records()[:2]
    batch = small_records()[2:]
    path = tmp_path / "full-disk.wal"
    for room in (0, 1, 70, 110, 200, 330):
        if path.exists():
            path.unlink()
        log = WriteAheadLog(path)
        log.begin(CHAIN, HEIGHT, KEY.public_key)
        log.append(*acked)
        real_write = os.write
        left = [room]

        def write(fd, data, real_write=real_write, left=left):
            if left[0] <= 0:
                raise OSError(errno.ENOSPC, "No space left on device")
            written = real_write(fd, bytes(data)[: left[0]])
            left[0] -= written
            return written

        def no_truncate(fd, length):
            raise OSError(errno.EIO, "cannot truncate")

        monkeypatch.setattr(wal_module.os, "write", write)
        monkeypatch.setattr(wal_module.os, "ftruncate", no_truncate)
        with pytest.raises(StorageError):
            log.append(*batch)
        monkeypatch.undo()
        with pytest.raises(StorageError):
            log.append(batch[0])  # nothing more until the log is read again
        log.close()
        got = begin(path)
        attempted = tuple(acked + batch)
        assert got[: len(acked)] == tuple(acked) and got == attempted[: len(got)], room
        assert len(got) < len(attempted), room


@needs_fork
def test_wal_cannot_be_opened_by_a_second_process(tmp_path):
    """Q1.  Two processes on one log: the second is refused while the first holds it."""
    path = tmp_path / "shared.wal"
    log = WriteAheadLog(path)
    log.begin(CHAIN, HEIGHT, KEY.public_key)

    def second():
        try:
            WriteAheadLog(path)
        except StorageError:
            return True
        return False

    assert in_child(second) == 0
    log.close()

    def after_close():
        other = WriteAheadLog(path)
        other.begin(CHAIN, HEIGHT, KEY.public_key)
        other.close()
        return True

    assert in_child(after_close) == 0


def test_wal_refuses_links_and_special_files_without_blocking(tmp_path):
    """Q1.  A symbolic link (even to a good log), a directory and a pipe at the log path."""
    good = tmp_path / "good.wal"
    data = build_log(good, small_records())
    link = tmp_path / "link.wal"
    link.symlink_to(good)
    fifo = tmp_path / "fifo.wal"
    os.mkfifo(fifo)
    (tmp_path / "dir.wal").mkdir()
    for path in (link, fifo, tmp_path / "dir.wal", tmp_path / "missing-dir" / "x.wal"):
        with pytest.raises(StorageError):
            WriteAheadLog(path)
    assert good.read_bytes() == data and link.is_symlink()


# ==============================================================================
# 2. The sign guard
# ==============================================================================


def test_two_guards_on_one_file_act_as_one(tmp_path):
    """Q2.  Before the review each guard trusted its own memory: two guards on one file
    (two cores in one process) each allowed a different message for the same slot."""
    path = tmp_path / "guard.json"
    first, second = SignGuard(path), SignGuard(path)
    assert first.authorize(5, 0, PREVOTE, D1)
    assert not second.would_allow(5, 0, PREVOTE, D2)
    assert not second.authorize(5, 0, PREVOTE, D2)  # the double sign
    assert second.authorize(5, 0, PREVOTE, D1)  # the identical message is still fine
    assert second.authorize(5, 0, PRECOMMIT, D2)
    assert not first.authorize(5, 0, PRECOMMIT, D1)
    assert not first.authorize(5, 0, PREVOTE, D1)  # earlier than what the other one signed
    assert first.authorize(5, 1, PREVOTE, D1) and not second.authorize(5, 1, PREVOTE, D2)
    assert SignGuard(path).last == SignRecord(5, 1, PREVOTE, D1)


@needs_fork
def test_a_second_process_cannot_use_the_guard(tmp_path):
    """Q2.  Two processes on one guard: the second cannot open it, and a forked copy of the
    first cannot sign with it.  The lock goes away with close()."""
    path = tmp_path / "guard.json"
    guard = SignGuard(path)
    assert guard.authorize(5, 0, PREVOTE, D1)

    def open_again():
        try:
            SignGuard(path)
        except StorageError:
            return True
        return False

    def use_inherited():
        if guard.would_allow(5, 0, PRECOMMIT, D2):
            return False
        try:
            guard.authorize(5, 0, PRECOMMIT, D2)
        except StorageError:
            return True
        return False

    assert in_child(open_again) == 0
    assert in_child(use_inherited) == 0
    assert guard.last == SignRecord(5, 0, PREVOTE, D1) and guard.authorize(5, 0, PRECOMMIT, D1)
    guard.close()

    def after_close():
        other = SignGuard(path)
        return other.last == SignRecord(5, 0, PRECOMMIT, D1) and other.authorize(5, 1, PREVOTE, D2)

    assert in_child(after_close) == 0
    assert SignGuard(path).last == SignRecord(5, 1, PREVOTE, D2)


@needs_fork
def test_guards_in_one_process_share_the_lock_until_the_last_is_closed(tmp_path):
    path = tmp_path / "guard.json"
    first, second = SignGuard(path), SignGuard(path)

    def refused():
        try:
            SignGuard(path)
        except StorageError:
            return True
        return False

    first.close()
    assert in_child(refused) == 0  # the second guard still holds it
    second.close()
    assert in_child(lambda: SignGuard(path).authorize(1, 0, PREVOTE, D1)) == 0


def test_a_closed_guard_authorizes_nothing(tmp_path):
    for path in (tmp_path / "guard.json", None):
        guard = SignGuard(path)
        assert guard.authorize(5, 0, PREVOTE, D1) and not guard.closed
        guard.close()
        guard.close()
        assert guard.closed and not guard.would_allow(5, 1, PREVOTE, D1)
        if path is None:
            assert not guard.authorize(5, 1, PREVOTE, D1)
        else:
            with pytest.raises(StorageError):
                guard.authorize(5, 1, PREVOTE, D1)
            with pytest.raises(StorageError):
                guard.authorize(5, 0, PREVOTE, D1)  # not even what it allowed before


def test_a_lock_file_that_was_removed_or_replaced_stops_the_guard(tmp_path):
    """Someone who removes the lock file lets a second process in: the first must stop."""
    path = tmp_path / "guard.json"
    lock = tmp_path / "guard.json.lock"
    guard = SignGuard(path)
    assert guard.authorize(5, 0, PREVOTE, D1) and lock.exists()
    lock.unlink()
    assert not guard.would_allow(5, 0, PRECOMMIT, D1)
    with pytest.raises(StorageError):
        guard.authorize(5, 0, PRECOMMIT, D1)
    lock.write_bytes(b"")  # a new file under the old name is not the lock we hold
    with pytest.raises(StorageError):
        guard.authorize(5, 0, PRECOMMIT, D1)
    assert guard.last == SignRecord(5, 0, PREVOTE, D1)


def test_a_guard_file_put_back_behind_a_running_guard_is_not_believed(tmp_path):
    """Q2.  The file is older than what the guard knows (an operator copied a backup over it)."""
    path = tmp_path / "guard.json"
    guard = SignGuard(path)
    assert guard.authorize(5, 0, PREVOTE, D1)
    old = path.read_bytes()
    assert guard.authorize(5, 2, PRECOMMIT, D1)
    path.write_bytes(old)
    assert not guard.authorize(5, 1, PREVOTE, D2) and not guard.authorize(5, 2, PRECOMMIT, D2)
    assert guard.authorize(5, 2, PRECOMMIT, D1) and guard.authorize(5, 3, PREVOTE, D2)
    # the same slot with another digest in the file: someone else signed; refuse everything
    path.write_bytes(canonical_bytes(SignRecord(5, 3, PREVOTE, D1).to_obj()))
    assert not guard.would_allow(5, 4, PREVOTE, D1)
    with pytest.raises(StorageError):
        guard.authorize(5, 4, PREVOTE, D1)
    # a file that became unreadable is not "nothing signed"
    path.write_bytes(b"garbage")
    with pytest.raises(StorageError):
        guard.authorize(6, 0, PREVOTE, D1)
    path.unlink()  # gone: the guard still remembers
    assert not guard.authorize(5, 3, PREVOTE, D1) and guard.authorize(5, 3, PREVOTE, D2)


def test_guard_refuses_links_and_special_files(tmp_path):
    """Before the review a dangling symbolic link read as "nothing signed yet"."""
    real = tmp_path / "real.json"
    real.write_bytes(canonical_bytes(SignRecord(5, 0, PREVOTE, D1).to_obj()))
    link = tmp_path / "link.json"
    link.symlink_to(real)
    dangling = tmp_path / "dangling.json"
    dangling.symlink_to(tmp_path / "nowhere.json")
    fifo = tmp_path / "fifo.json"
    os.mkfifo(fifo)
    for path in (link, dangling, fifo, tmp_path):
        with pytest.raises(StorageError):
            SignGuard(path)
    assert names_in(tmp_path) == ["dangling.json", "fifo.json", "link.json", "real.json"]  # no lock files
    # a link planted at the lock name is not followed either
    victim = tmp_path / "victim"
    victim.write_bytes(b"keep me")
    (tmp_path / "real.json.lock").symlink_to(victim)
    with pytest.raises(StorageError):
        SignGuard(real)
    assert victim.read_bytes() == b"keep me"


def test_a_record_found_on_disk_is_made_durable_before_it_is_relied_on(tmp_path, monkeypatch):
    """The writer may have died between the rename and the fsync of the directory.  The record
    is visible to the next process, which answers an identical request from it without
    writing: so it has to sync what it found."""
    path = tmp_path / "guard.json"
    path.write_bytes(canonical_bytes(SignRecord(5, 0, PREVOTE, D1).to_obj()))
    synced = []
    real_fsync = os.fsync

    def fsync(fd):
        synced.append("dir" if os.path.isdir(f"/proc/self/fd/{fd}") else "file")
        real_fsync(fd)

    monkeypatch.setattr(signguard_module.os, "fsync", fsync)
    guard = SignGuard(path)
    assert synced == ["file", "dir", "file"]  # the record, its directory entry, then the "has signed" note
    assert guard.authorize(5, 0, PREVOTE, D1) and synced == ["file", "dir", "file"]
    monkeypatch.undo()
    guard.close()

    def failing(fd):
        raise OSError(errno.EIO, "cannot sync")

    monkeypatch.setattr(signguard_module.os, "fsync", failing)
    with pytest.raises(StorageError):
        SignGuard(path)


class Crash(BaseException):
    """The process dies here."""


@pytest.mark.parametrize("seed", range(4))
def test_crashes_at_every_step_of_authorize_never_allow_a_double_sign(tmp_path, monkeypatch, seed):
    """Q2.  Every interleaving of authorize / crash / restart.

    The process is killed before each system call of the write in turn.  Whatever
    ``authorize`` said yes to counts as signed.  Across all restarts no slot is ever
    allowed two digests, nothing is allowed below what was already signed, and the file
    is never behind a released signature."""
    path = tmp_path / "guard.json"
    rng = random.Random(seed)
    names = ("open", "write", "fsync", "replace", "close")
    real = {name: getattr(os, name) for name in names}
    countdown = [0]

    def arm(name):
        def patched(*args, **kwargs):
            if countdown[0] > 0:
                countdown[0] -= 1
                if countdown[0] == 0:
                    raise Crash(name)
            return real[name](*args, **kwargs)

        return patched

    for name in names:
        monkeypatch.setattr(signguard_module.os, name, arm(name))

    released = {}  # (height, round, step) -> digest
    highest = (0, 0, 0)
    guard = SignGuard(path)
    position = [5, 0, 0]
    steps = (PROPOSE, PREVOTE, PRECOMMIT)
    crashes = 0
    for attempt in range(150):
        move = rng.random()
        if move < 0.25:
            position = [position[0], position[1], min(position[2] + 1, 2)]
        elif move < 0.4:
            position = [position[0], position[1] + 1, rng.randrange(3)]
        elif move < 0.5:
            position = [position[0] + 1, 0, 0]
        elif move < 0.6:
            position = [position[0], max(position[1] - 1, 0), rng.randrange(3)]  # a request from the past
        slot = (position[0], position[1], steps[position[2]])
        order = (position[0], position[1], position[2])
        digest = rng.choice((D1, D2))
        countdown[0] = rng.randrange(0, 12)  # 0: no crash; otherwise die at that system call
        try:
            allowed = guard.authorize(slot[0], slot[1], slot[2], digest)
        except Crash:
            crashes += 1
            countdown[0] = 0
            guard.close()
            guard = SignGuard(path)  # the restart
            if guard.last is not None:
                assert guard.last.position() >= highest
            continue
        countdown[0] = 0
        if allowed:
            assert released.get(slot, digest) == digest, "two digests for one slot"
            assert order >= highest, "signed below something already signed"
            released[slot] = digest
            highest = order
            assert SignRecord.from_obj(canonical_loads(path.read_bytes())).position() == order
    assert crashes > 10 and len(released) > 10


# -- the restore marker ----------------------------------------------------------


def test_restore_marker_round_trip_and_strict_decoding(tmp_path):
    for marker in (RestoreMarker(7), RestoreMarker(7, 8), RestoreMarker(0, 2**53 - 1)):
        assert RestoreMarker.from_obj(canonical_loads(canonical_bytes(marker.to_obj()))) == marker
        write_restore_marker(tmp_path, marker)
        assert read_restore_marker(tmp_path) == marker
        assert names_in(tmp_path) == [RESTORE_MARKER_FILE]  # no temporary file is left
        assert stat.S_IMODE((tmp_path / RESTORE_MARKER_FILE).stat().st_mode) == 0o600
    good = RestoreMarker(7, 9).to_obj()
    bad = [
        None,
        [],
        {**good, "extra": 1},
        {key: value for key, value in good.items() if key != "signed_through"},
        {**good, "kind": "something-else"},
        {**good, "version": 2},
        {**good, "version": True},
        {**good, "restored_height": -1},
        {**good, "restored_height": True},
        {**good, "restored_height": "7"},
        {**good, "restored_height": 2**53},
        {**good, "signed_through": 7},  # not above the restored height
        {**good, "signed_through": 3},
        {**good, "signed_through": False},
        {**good, "signed_through": "9"},
        {**good, "signed_through": 2**53},
    ]
    for obj in bad:
        with pytest.raises(StorageError):
            RestoreMarker.from_obj(obj)
    for arguments in ((7, 7), (7, 0), (-1, None), (True, None), (7, True)):
        with pytest.raises(StorageError):
            RestoreMarker(*arguments)
    with pytest.raises(StorageError):
        write_restore_marker(tmp_path, {"signed_through": None})  # type: ignore[arg-type]
    assert read_restore_marker(tmp_path / "nowhere") is None


def test_a_guard_under_a_restore_marker_signs_nothing_until_a_height_is_given(tmp_path):
    """Q2.  The guard file came out of a backup: it may be older than what was signed."""
    data = tmp_path / "data"
    (data / "consensus" / "guard").mkdir(parents=True)
    path = data / "consensus" / "guard" / "signguard.json"
    path.write_bytes(canonical_bytes(SignRecord(5, 0, PREVOTE, D1).to_obj()))  # as old as the backup
    write_restore_marker(data, RestoreMarker(4))
    guard = SignGuard(path)
    assert guard.blocked_by_restore and guard.restore_floor is None
    for request in ((5, 0, PREVOTE, D1), (5, 0, PRECOMMIT, D1), (6, 0, PREVOTE, D2), (10**6, 0, PROPOSE, D1)):
        assert not guard.would_allow(*request) and not guard.authorize(*request)
    assert guard.last == SignRecord(5, 0, PREVOTE, D1)  # and nothing was written
    guard.close()

    write_restore_marker(data, RestoreMarker(4, 12))
    guard = SignGuard(path)
    assert not guard.blocked_by_restore and guard.restore_floor == 12
    for request in ((5, 0, PREVOTE, D1), (5, 0, PRECOMMIT, D1), (6, 0, PREVOTE, D2), (12, 99, PRECOMMIT, D1)):
        assert not guard.would_allow(*request) and not guard.authorize(*request)
    assert guard.authorize(13, 0, PREVOTE, D2) and not guard.authorize(13, 0, PREVOTE, D1)
    guard.close()
    # a guard file that is missing altogether (it was not in the backup) is covered too
    fresh = SignGuard(data / "consensus" / "guard" / "other-validator.json")
    assert not fresh.authorize(12, 0, PREVOTE, D1) and fresh.authorize(13, 0, PREVOTE, D1)


def test_restore_markers_are_found_in_every_directory_above_the_guard(tmp_path):
    root = tmp_path / "a"
    deep = root / "b" / "c"
    deep.mkdir(parents=True)
    (tmp_path / "sibling").mkdir()
    write_restore_marker(tmp_path / "sibling", RestoreMarker(1))  # not above the guard: ignored
    assert SignGuard(deep / "g.json").restore_floor is None
    write_restore_marker(root, RestoreMarker(3, 20))
    write_restore_marker(deep, RestoreMarker(3, 9))
    guard = SignGuard(deep / "g.json")
    assert guard.restore_floor == 20 and not guard.blocked_by_restore  # the highest of them
    write_restore_marker(root / "b", RestoreMarker(3))
    assert SignGuard(deep / "g.json").blocked_by_restore  # one unanswered marker blocks
    # the guard directory reached through a link: both the name and the real place count
    (tmp_path / "elsewhere").mkdir()
    write_restore_marker(tmp_path / "elsewhere", RestoreMarker(1, 50))
    (tmp_path / "elsewhere" / "guard").mkdir()
    (tmp_path / "via").symlink_to(tmp_path / "elsewhere" / "guard")
    assert SignGuard(tmp_path / "via" / "g.json").restore_floor == 50
    # the in-memory guard has no directory and no marker
    assert SignGuard(None).authorize(1, 0, PREVOTE, D1)


@pytest.mark.parametrize("damage", ["garbage", "not-canonical", "empty", "symlink", "directory", "oversized"])
def test_a_marker_that_cannot_be_trusted_stops_the_guard_from_loading(tmp_path, damage):
    """A damaged marker must not read as "never restored"."""
    marker = tmp_path / RESTORE_MARKER_FILE
    good = canonical_bytes(RestoreMarker(3, 9).to_obj())
    if damage == "garbage":
        marker.write_bytes(b"\x00\x01")
    elif damage == "not-canonical":
        marker.write_bytes(good + b"\n")
    elif damage == "empty":
        marker.write_bytes(b"")
    elif damage == "symlink":
        (tmp_path / "real").write_bytes(good)
        marker.symlink_to(tmp_path / "real")
    elif damage == "directory":
        marker.mkdir()
    else:
        marker.write_bytes(good + b" " * 5000)
    (tmp_path / "guard").mkdir()
    with pytest.raises(StorageError):
        SignGuard(tmp_path / "guard" / "g.json")
    with pytest.raises(StorageError):
        read_restore_marker(tmp_path)


# ==============================================================================
# 3. Evidence
# ==============================================================================


def validators():
    return ValidatorSet([Validator(KEY.public_key), Validator(OTHER.public_key)])


def header(key, round_, value_id, valid_round=-1, height=7, chain_id=CHAIN):
    return ProposalHeader.of(sign_proposal(key, chain_id, height, round_, b"value", value_id, valid_round), value_id)


def test_proposal_evidence_needs_two_conflicting_signed_headers_for_one_slot(tmp_path):
    """Q3 for the proposal kind (the vote kind has the same tests in test_consensus_messages)."""
    vs = validators()
    a, b = header(KEY, 3, ID_A), header(KEY, 3, ID_B)
    relock = header(KEY, 3, ID_A, valid_round=1)
    evidence = DuplicateProposalEvidence.of(b, a)
    assert evidence == DuplicateProposalEvidence.of(a, b) and (evidence.proposal_a, evidence.proposal_b) == (a, b)
    assert verify_evidence(evidence, vs, CHAIN) and evidence.validator == KEY.public_key
    assert verify_evidence(DuplicateProposalEvidence.of(relock, a), vs, CHAIN)  # same value, another proof of lock
    assert offence(evidence) == (KIND_DUPLICATE_PROPOSAL, KEY.public_key, 7, 3, PROPOSE)
    # not canonical order, the same statement twice, statements for different slots or signers
    assert not verify_evidence(DuplicateProposalEvidence(b, a), vs, CHAIN)
    assert not verify_evidence(DuplicateProposalEvidence(a, a), vs, CHAIN)
    for other in (header(KEY, 4, ID_B), header(KEY, 3, ID_B, height=8), header(OTHER, 3, ID_B)):
        assert not verify_evidence(DuplicateProposalEvidence(a, other), vs, CHAIN)
        assert not verify_evidence(DuplicateProposalEvidence(other, a), vs, CHAIN)
    # what an honest proposer signs: the same value again in a later round
    assert not verify_evidence(DuplicateProposalEvidence(a, header(KEY, 4, ID_A, valid_round=3)), vs, CHAIN)
    # replay across chains, in either direction
    foreign = DuplicateProposalEvidence.of(header(KEY, 3, ID_A, chain_id="other"), header(KEY, 3, ID_B, chain_id="other"))
    assert verify_evidence(foreign, vs, "other") and not verify_evidence(foreign, vs, CHAIN)
    assert not verify_evidence(evidence, vs, "other")
    mixed = DuplicateProposalEvidence(a, header(KEY, 3, ID_B, chain_id="other"))
    assert not verify_evidence(mixed, vs, CHAIN) and not verify_evidence(mixed, vs, "other")
    # the wrong validator cannot be convicted: put another name on valid signatures
    framed_a = ProposalHeader(a.height, a.round, a.value_id, a.valid_round, OTHER.public_key, a.signature)
    framed_b = ProposalHeader(b.height, b.round, b.value_id, b.valid_round, OTHER.public_key, b.signature)
    assert not verify_evidence(DuplicateProposalEvidence(framed_a, framed_b), vs, CHAIN)
    # one honest header and one forged
    forged = ProposalHeader(b.height, b.round, b.value_id, b.valid_round, KEY.public_key, header(OTHER, 3, ID_B).signature)
    assert not verify_evidence(DuplicateProposalEvidence(a, forged), vs, CHAIN)
    # a signer outside the validator set
    assert not verify_evidence(evidence, ValidatorSet([Validator(OTHER.public_key)]), CHAIN)


def test_evidence_cannot_be_built_from_messages_of_different_kinds_or_honest_pairs():
    """Q3.  A vote signature does not pass as a proposal signature or the other way round,
    and what one honest validator signs in one round is never evidence."""
    vs = validators()
    prevote = sign_vote(KEY, CHAIN, PREVOTE, 7, 3, ID_A)
    precommit = sign_vote(KEY, CHAIN, PRECOMMIT, 7, 3, ID_B)
    nil_precommit = sign_vote(KEY, CHAIN, PRECOMMIT, 7, 3, None)
    proposal = header(KEY, 3, ID_B)
    # an honest validator: proposes B, prevotes A (it was locked), precommits nil
    for pair in ((prevote, precommit), (prevote, nil_precommit), (nil_precommit, prevote)):
        assert not verify_evidence(DuplicateVoteEvidence(*pair), vs, CHAIN)
    # the proposal signature under a vote, and a vote signature under a proposal
    as_vote = Vote(PREVOTE, 7, 3, ID_B, KEY.public_key, proposal.signature)
    assert not verify_evidence(DuplicateVoteEvidence(prevote, as_vote), vs, CHAIN)
    as_header = ProposalHeader(7, 3, ID_A, -1, KEY.public_key, prevote.signature)
    assert not verify_evidence(DuplicateProposalEvidence(as_header, proposal), vs, CHAIN)
    # a prevote signature reused for the precommit of the same value
    relabelled = Vote(PRECOMMIT, 7, 3, ID_A, KEY.public_key, prevote.signature)
    assert not verify_evidence(DuplicateVoteEvidence(relabelled, precommit), vs, CHAIN)
    # the wrong validator cannot be convicted with someone else's two votes
    a, b = sign_vote(KEY, CHAIN, PREVOTE, 7, 3, ID_A), sign_vote(KEY, CHAIN, PREVOTE, 7, 3, ID_B)
    framed = [Vote(v.type, v.height, v.round, v.value_id, OTHER.public_key, v.signature) for v in (a, b)]
    assert verify_evidence(DuplicateVoteEvidence(a, b), vs, CHAIN)
    assert not verify_evidence(DuplicateVoteEvidence(*framed), vs, CHAIN)
    assert offence(DuplicateVoteEvidence(a, b)) == (KIND_DUPLICATE_VOTE, KEY.public_key, 7, 3, PREVOTE)
    # objects of the wrong type inside the evidence: False, not an exception
    for junk in (
        DuplicateVoteEvidence(proposal, proposal),  # type: ignore[arg-type]
        DuplicateProposalEvidence(prevote, precommit),  # type: ignore[arg-type]
        DuplicateProposalEvidence(None, proposal),  # type: ignore[arg-type]
        DuplicateVoteEvidence(a, {"type": PREVOTE}),  # type: ignore[arg-type]
    ):
        assert verify_evidence(junk, vs, CHAIN) is False
    for chain_id in ("", None, 7, b"review-chain"):
        assert verify_evidence(DuplicateVoteEvidence(a, b), vs, chain_id) is False  # type: ignore[arg-type]


def mutations(value):
    """Wrong-typed and slightly wrong versions of one JSON value."""
    yield from (None, True, 0, -1, 2**53, "", "zz", [], {}, [value], {"x": value})
    if isinstance(value, str):
        yield from (value.upper() if value.upper() != value else value + "0", value[:-2], value + "00", " " + value)
    if isinstance(value, int) and not isinstance(value, bool):
        yield from (str(value), value + 2**40)


def test_evidence_decoding_is_strict_for_both_kinds():
    """Q3.  Every field of both encodings: missing, extra, wrong type, wrong length.  A
    decoder may only raise ConsensusError, and what it accepts encodes back to the same bytes."""
    votes = DuplicateVoteEvidence.of(sign_vote(KEY, CHAIN, PREVOTE, 7, 3, None), sign_vote(KEY, CHAIN, PREVOTE, 7, 3, ID_B))
    proposals = DuplicateProposalEvidence.of(header(KEY, 3, ID_A), header(KEY, 3, ID_B, valid_round=2))
    for evidence, kind in ((votes, KIND_DUPLICATE_VOTE), (proposals, KIND_DUPLICATE_PROPOSAL)):
        obj = evidence_to_obj(evidence)
        assert obj["kind"] == kind and evidence_from_obj(canonical_loads(canonical_bytes(obj))) == evidence
        assert verify_evidence(evidence_from_obj(obj), validators(), CHAIN)
        tried = accepted = 0
        for bad in (None, [], "x", {}, {"kind": kind}, {**obj, "extra": 1}, {**obj, "kind": "other"}, {**obj, "kind": None}):
            with pytest.raises(ConsensusError):
                evidence_from_obj(bad)
        inner = obj["evidence"]
        for name in inner:
            for field in list(inner[name]) + ["extra"]:
                candidates = list(mutations(inner[name].get(field))) + ["<missing>"]
                for candidate in candidates:
                    message = dict(inner[name])
                    if candidate == "<missing>":
                        message.pop(field, None)
                    else:
                        message[field] = candidate
                    if message == inner[name]:
                        continue
                    changed = {"evidence": {**inner, name: message}, "kind": kind}
                    tried += 1
                    try:
                        decoded = evidence_from_obj(changed)
                    except ConsensusError:
                        continue
                    accepted += 1  # well-formed but different: it must not verify, and must round-trip
                    assert evidence_to_obj(decoded) == changed
                    assert not verify_evidence(decoded, validators(), CHAIN)
        assert tried > 150 and accepted < tried // 4
    # the kind tag cannot relabel one encoding as the other
    for evidence, other in ((votes, KIND_DUPLICATE_PROPOSAL), (proposals, KIND_DUPLICATE_VOTE)):
        with pytest.raises(ConsensusError):
            evidence_from_obj({"evidence": evidence.to_obj(), "kind": other})
    for junk in (None, "x", votes.vote_a):
        with pytest.raises(ConsensusError):
            evidence_to_obj(junk)  # type: ignore[arg-type]
        with pytest.raises(ConsensusError):
            offence(junk)  # type: ignore[arg-type]


# ==============================================================================
# 4. Node backup and restore
# ==============================================================================


def guard_path(data):
    return data / "consensus" / "signguard-validator.json"


def test_a_restored_validator_cannot_sign_what_it_may_have_signed_before(tmp_path, net, chain):
    """Q2 and Q4, end to end.  The validator is backed up at height 6, goes on to sign at
    height 7, is lost and restored.  Its guard file is as old as the backup."""
    node = Node(tmp_path, net, chain)
    (node.data / "consensus").mkdir()
    guard = SignGuard(guard_path(node.data))
    assert guard.authorize(6, 0, PRECOMMIT, D1)
    backup_node(node.manager(), node.data)
    assert guard.authorize(7, 0, PREVOTE, D1)  # signed after the backup: the backup cannot know
    guard.close()
    shutil.rmtree(node.data)

    restored = tmp_path / "restored"
    report = restore_node(node.manager(), restored, net.genesis)
    assert report.chain.height == 6 and report.restore_marker == RestoreMarker(6, None)
    assert restore_marker(restored) == RestoreMarker(6, None)
    reborn = SignGuard(guard_path(restored))
    assert reborn.last == SignRecord(6, 0, PRECOMMIT, D1)  # the old record: it would allow (7, 0, prevote, D2)
    assert reborn.blocked_by_restore
    assert not reborn.authorize(7, 0, PREVOTE, D2)  # the double sign, refused
    assert not reborn.authorize(7, 0, PREVOTE, D1) and not reborn.authorize(99, 0, PREVOTE, D1)
    reborn.close()

    # The hazard itself, shown on a copy without the marker: this is what the marker prevents.
    unmarked = tmp_path / "unmarked"
    shutil.copytree(restored, unmarked)
    (unmarked / RESTORE_MARKER_FILE).unlink()
    assert SignGuard(guard_path(unmarked)).authorize(7, 0, PREVOTE, D2)

    # The operator learns that the network is at height 11: the validator signed at most at 12.
    for wrong in (6, 0, -1, True, None, "12", 2**53):
        with pytest.raises(BackupError):
            allow_signing_after_restore(restored, wrong)  # type: ignore[arg-type]
    assert restore_marker(restored) == RestoreMarker(6, None)
    assert allow_signing_after_restore(restored, 12) == RestoreMarker(6, 12)
    reborn = SignGuard(guard_path(restored))
    assert reborn.restore_floor == 12 and not reborn.blocked_by_restore
    assert not reborn.authorize(7, 0, PREVOTE, D2) and not reborn.authorize(12, 5, PRECOMMIT, D2)
    assert reborn.authorize(13, 0, PREVOTE, D2)
    reborn.close()
    with pytest.raises(BackupError):
        allow_signing_after_restore(tmp_path / "unmarked", 12)  # was never restored: nothing to allow
    with pytest.raises(BackupError):
        restore_node(node.manager(), tmp_path / "x", net.genesis, signed_through=-1)
    with pytest.raises(BackupError):
        restore_node(node.manager(), tmp_path / "x", net.genesis, signed_through=True)
    assert not (tmp_path / "x").exists()


def test_the_marker_is_in_the_directory_before_the_directory_is_in_place(tmp_path, net, chain, monkeypatch):
    """A crash between "restored" and "marked" would leave a validator directory without its
    marker, so the marker is written while the tree is still in the staging area."""
    node = Node(tmp_path, net, chain)
    backup_node(node.manager(), node.data)
    restored = tmp_path / "restored"
    seen = []
    from medivote.backup import manager as manager_module

    real_move = manager_module._move_into_place

    def move(staging_fd, name, parent_fd, base, tree_fd, dest):
        seen.append((restored.exists(), RESTORE_MARKER_FILE in os.listdir(tree_fd)))
        return real_move(staging_fd, name, parent_fd, base, tree_fd, dest)

    monkeypatch.setattr(manager_module, "_move_into_place", move)
    report = restore_node(node.manager(), restored, net.genesis, signed_through=3)
    assert seen == [(False, True)]
    # a height at or below the restored chain cannot be right: raised to the least that can be
    assert report.restore_marker == RestoreMarker(6, 7) == restore_marker(restored)
    assert restore_node(node.manager(), tmp_path / "again", net.genesis, signed_through=40).restore_marker == RestoreMarker(6, 40)


def test_a_backup_of_a_restored_directory_keeps_what_the_earlier_marker_forbids(tmp_path, net, chain):
    node = Node(tmp_path, net, chain)
    write_restore_marker(node.data, RestoreMarker(2, 30))  # this node was restored once before
    backup_node(node.manager(), node.data)
    first = restore_node(node.manager(), tmp_path / "one", net.genesis, signed_through=9)
    assert first.restore_marker == RestoreMarker(6, 30)  # never lower than the earlier marker
    second = restore_node(node.manager(), tmp_path / "two", net.genesis)
    assert second.restore_marker == RestoreMarker(6, None)  # unanswered blocks everything anyway
    third = restore_node(node.manager(), tmp_path / "three", net.genesis, signed_through=44)
    assert third.restore_marker == RestoreMarker(6, 44)
    # a damaged marker in the backup is replaced, it does not stop the recovery
    (node.data / RESTORE_MARKER_FILE).write_bytes(b"damaged")
    node.clock.now += 3_600_000
    backup_node(node.manager(), node.data)
    fourth = restore_node(node.manager(), tmp_path / "four", net.genesis, signed_through=8)
    assert fourth.restore_marker == RestoreMarker(6, 8) == restore_marker(tmp_path / "four")


def test_restore_never_touches_a_directory_that_holds_something(tmp_path, net, chain):
    """Q4.  A restore never overwrites a data directory, newer or not; and rollback protection
    holds for a named older backup as well as for the newest."""
    node = Node(tmp_path, net, chain, blocks=4)
    old = backup_node(node.manager(), node.data)
    node.clock.now += 3_600_000
    node.append(5, 6, 7)
    new = backup_node(node.manager(), node.data)
    assert (old.chain.height, new.chain.height) == (4, 7) and old.object_name != new.object_name
    before = {path.name: path.read_bytes() for path in node.store.iterdir() if path.is_file()}
    for arguments in ({}, {"archive_name": old.object_name}, {"min_height": 7}):
        with pytest.raises(BackupError):
            restore_node(node.manager(), node.data, net.genesis, **arguments)  # the live directory
    assert {path.name: path.read_bytes() for path in node.store.iterdir() if path.is_file()} == before
    assert not (node.data / RESTORE_MARKER_FILE).exists()
    # an older, perfectly valid archive does not get past min_height, by name or by fallback
    with pytest.raises(BackupError, match="rollback refused"):
        restore_node(node.manager(), tmp_path / "r1", net.genesis, archive_name=old.object_name, min_height=5)
    node.remove_everywhere(new.object_name)  # storage that withholds the newer backup
    with pytest.raises(BackupError, match="rollback refused"):
        restore_node(node.manager(), tmp_path / "r2", net.genesis, min_height=5)
    assert not (tmp_path / "r1").exists() and not (tmp_path / "r2").exists()
    assert restore_node(node.manager(), tmp_path / "r3", net.genesis, min_height=4).chain.height == 4


def test_guard_and_marker_files_do_not_trip_the_private_key_rules(tmp_path, net, chain):
    """The files this review adds to a data directory (the guard's lock file, the restore
    marker) and the guard file itself go into a backup like any ordinary file."""
    node = Node(tmp_path, net, chain)
    (node.data / "consensus").mkdir()
    guard = SignGuard(guard_path(node.data))
    assert guard.authorize(6, 0, PRECOMMIT, D1)
    write_restore_marker(node.data, RestoreMarker(2, 5))
    report = backup_node(node.manager(), node.data)
    assert report.key_files == ("keys/validator.json",)
    guard.close()
    restore_node(node.manager(), tmp_path / "restored", net.genesis)
    names = sorted(path.name for path in (tmp_path / "restored" / "consensus").iterdir())
    assert names == ["signguard-validator.json", "signguard-validator.json.lock"]
    assert BLOCK_STORE_DIR in os.listdir(tmp_path / "restored")
    assert backup_chain.restore_marker(tmp_path / "restored") == RestoreMarker(6, None)


@pytest.mark.parametrize(
    "content",
    [
        b"\xef\xbb\xbf" + bytes(range(7, 39)).hex().encode() + b"\r\n",
        b"\xef\xbb\xbf" + b'{"private_key": "' + bytes(range(7, 39)).hex().encode() + b'"}',
        ("\ufeff" + bytes(range(7, 39)).hex() + "\r\n").encode("utf-16-le"),
        ("\ufeff" + '{"priv_key": {"value": "' + bytes(range(7, 39)).hex() + '"}}').encode("utf-16-le"),
        ("\ufeff" + "ocean ladder velvet copper window breeze garden marble silver candle forest meadow\r\n").encode("utf-16-be"),
        ("\ufeff-----BEGIN " + "PRIVATE KEY-----\r\nAAAA\r\n-----END " + "PRIVATE KEY-----\r\n").encode("utf-16-le"),
    ],
    ids=["utf8-bom-hex", "utf8-bom-json", "utf16-hex", "utf16-json", "utf16-phrase", "utf16-pem"],
)
def test_a_raw_key_saved_with_a_byte_order_mark_is_still_a_raw_key(tmp_path, net, chain, content):
    """Q4.  Before the review a key file written by a Windows editor or shell (UTF-8 with a
    mark, or UTF-16) went into the backup unnoticed: none of the documented shapes matched."""
    node = Node(tmp_path, net, chain)
    (node.data / "notes.txt").write_bytes(content)
    with pytest.raises(BackupError, match="notes.txt"):
        backup_node(node.manager(), node.data)
    assert node.all_stored() == []
    # ordinary text with a mark is still ordinary
    (node.data / "notes.txt").write_bytes("\ufeffThe node keeps its blocks in the blocks directory.\r\n".encode("utf-16-le"))
    (node.data / "more.txt").write_bytes(b"\xef\xbb\xbf" + b'{"public_key": "' + bytes(range(7, 39)).hex().encode() + b'"}')
    assert backup_node(node.manager(), node.data).key_files == ("keys/validator.json",)


# ==============================================================================
# 5. The guard under the real driver
# ==============================================================================


def test_a_restored_validator_under_the_driver_follows_without_signing(tmp_path):
    """Q2, with ``ChainDriver`` (not edited by the review): a chain with one validator, which
    signs and decides alone.  Under a restore marker it signs nothing and decides nothing;
    above the marker's height it carries on."""
    from medivote.chain.consensus import Broadcast

    from .test_chain_driver import Bench as DriverBench
    from .test_chain_driver import Solo
    from .test_chain_app import Toy

    toy = Toy(n=1)
    bench = DriverBench(tmp_path)
    try:
        run = Solo(bench.driver(toy), bench.clock, toy).grow(3)
        assert run.driver.height == 3
        bench.close(run.driver)
        node = tmp_path / "node"

        def restart():
            driver = bench.driver(toy)
            actions = driver.start()
            signed = [action for action in actions if isinstance(action, Broadcast)]
            height = driver.height
            bench.close(driver)
            return signed, height

        signed, height = restart()  # the control: nothing in the way, height 4 is signed and decided
        assert signed and height == 4
        write_restore_marker(node, RestoreMarker(4))  # "restored at height 4", nobody has said more
        assert restart() == ([], 4)
        write_restore_marker(node, RestoreMarker(4, 5))  # signed through 5 at most: height 5 is not signed
        assert restart() == ([], 4)
        write_restore_marker(node, RestoreMarker(3, 4))  # height 4 is the last it may have signed: 5 is free
        signed, height = restart()
        assert signed and height == 5
    finally:
        for store in bench.stores:
            store.close()


# ==============================================================================
# 6. A guard record that is missing, or older than the log (second pass of the review)
# ==============================================================================

from pathlib import Path  # noqa: E402

from medivote.chain.consensus.core import sign_digest  # noqa: E402
from medivote.chain.consensus.messages import SIG_TAG_PROPOSAL, proposal_sign_bytes  # noqa: E402
from medivote.chain.consensus.signguard import LOCK_SUFFIX, SIGNED_FLAG  # noqa: E402
from medivote.chain.consensus.wal import ProposalLogged, reconcile_sign_guard, signed_slots  # noqa: E402
from medivote.chain.commit import SIG_TAG_VOTE, vote_sign_bytes  # noqa: E402

from .test_consensus_core import CHAIN as CORE_CHAIN  # noqa: E402
from .test_consensus_core import HEIGHT as CORE_HEIGHT  # noqa: E402
from .test_consensus_core import V1, V2, sent  # noqa: E402
from .test_consensus_core import Bench as CoreBench  # noqa: E402
from .test_consensus_wal import Disk as WalDisk  # noqa: E402
from .test_consensus_wal import digest_of_vote, lock_state, locked_in_round_zero  # noqa: E402


def lock_of(path):
    return Path(str(path) + LOCK_SUFFIX)


def test_a_guard_that_has_signed_and_lost_its_record_does_not_start_afresh(tmp_path):
    """The record file is deleted (or lost) while the rest of the guard directory survives.
    Before the review that guard opened as new and signed the same slot again."""
    path = tmp_path / "guard.json"
    guard = SignGuard(path)
    assert lock_of(path).read_bytes() == b""  # opened, nothing signed: nothing claimed
    guard.close()
    assert SignGuard(path).last is None  # a guard that never signed may be opened again and again
    guard = SignGuard(path)
    assert guard.authorize(7, 0, PREVOTE, D1)
    assert lock_of(path).read_bytes() == SIGNED_FLAG
    guard.close()

    path.unlink()
    for _ in range(2):  # and trying again does not help
        with pytest.raises(StorageError, match="missing although this guard has signed"):
            SignGuard(path)
    assert not path.exists() and names_in(tmp_path) == ["guard.json.lock"]

    # The operator's two ways out.  A marker that still says nothing lets the guard open, blocked:
    write_restore_marker(tmp_path, RestoreMarker(6))
    guard = SignGuard(path)
    assert guard.blocked_by_restore and not guard.authorize(7, 0, PREVOTE, D2) and not guard.authorize(99, 0, PREVOTE, D2)
    guard.close()
    # ... and one with a height says how far the validator got: nothing at or below it.
    write_restore_marker(tmp_path, RestoreMarker(6, 8))
    guard = SignGuard(path)
    assert guard.last is None and guard.restore_floor == 8
    assert not guard.authorize(7, 0, PREVOTE, D2) and not guard.authorize(8, 3, PRECOMMIT, D2)
    assert guard.authorize(9, 0, PREVOTE, D2)
    guard.close()


def test_the_has_signed_note_is_written_after_the_record_and_repaired_on_open(tmp_path, monkeypatch):
    """A crash between the record and the note must not brick the guard (the note comes
    second), and a record without a note gets its note when it is next opened."""
    path = tmp_path / "guard.json"
    guard = SignGuard(path)
    order = []
    real_replace, real_pwrite = os.replace, os.pwrite
    monkeypatch.setattr(signguard_module.os, "replace", lambda a, b: (order.append("record"), real_replace(a, b))[1])
    monkeypatch.setattr(signguard_module.os, "pwrite", lambda *a: (order.append("note"), real_pwrite(*a))[1])
    assert guard.authorize(7, 0, PREVOTE, D1)
    assert order == ["record", "note"]
    assert guard.authorize(7, 0, PRECOMMIT, D1) and order == ["record", "note", "record"]  # once is enough
    guard.close()
    monkeypatch.undo()

    lock_of(path).write_bytes(b"")  # the state after a crash between the two
    guard = SignGuard(path)
    assert guard.last == SignRecord(7, 0, PRECOMMIT, D1) and lock_of(path).read_bytes() == SIGNED_FLAG
    guard.close()

    # a note that cannot be written: the signature is not released, and the next try completes it
    lock_of(path).write_bytes(b"")
    guard = SignGuard(tmp_path / "other.json")
    monkeypatch.setattr(signguard_module.os, "pwrite", lambda *a: (_ for _ in ()).throw(OSError(errno.ENOSPC, "full")))
    with pytest.raises(StorageError):
        guard.authorize(7, 1, PREVOTE, D1)
    assert not guard.authorize(7, 1, PREVOTE, D2)  # the record is on disk: the slot is taken
    monkeypatch.undo()
    assert guard.authorize(7, 1, PREVOTE, D1)
    assert lock_of(tmp_path / "other.json").read_bytes() == SIGNED_FLAG
    guard.close()

    # a note that was cut short by a crash is completed, not taken for damage
    lock_of(path).write_bytes(SIGNED_FLAG[:3])
    guard = SignGuard(path)
    assert guard.last == SignRecord(7, 0, PRECOMMIT, D1) and lock_of(path).read_bytes() == SIGNED_FLAG
    guard.close()

    lock_of(path).write_bytes(b"something else")  # a lock file that is not ours to interpret
    with pytest.raises(StorageError):
        SignGuard(path)
    lock_of(path).write_bytes(SIGNED_FLAG + b"x")
    with pytest.raises(StorageError):
        SignGuard(path)


def test_a_guard_without_a_record_in_a_node_with_blocks_sits_out_what_it_may_have_signed(tmp_path):
    """The whole guard directory is lost and the block store is not.  Only the node can know
    that, so it says so: ``note_chain_height``."""
    guard = SignGuard(tmp_path / "guard.json")
    assert guard.missing_record_floor is None
    assert guard.note_chain_height(0) is None  # a new chain: nothing can have been signed
    assert guard.would_allow(1, 0, PREVOTE, D1)
    assert guard.note_chain_height(6) == 7 == guard.missing_record_floor
    for height, round_, step in ((1, 0, PREVOTE), (6, 9, PRECOMMIT), (7, 0, PROPOSE), (7, 5, PRECOMMIT)):
        assert not guard.would_allow(height, round_, step, D1)
        assert not guard.authorize(height, round_, step, D1)
    assert guard.last is None and not (tmp_path / "guard.json").exists()  # nothing was recorded either
    assert guard.note_chain_height(3) == 7  # never lowered
    assert guard.authorize(8, 0, PREVOTE, D1)  # the chain went on without it: it may sign again
    assert guard.note_chain_height(20) == 7  # it has a record now: the rule is about guards without one
    assert guard.authorize(8, 0, PRECOMMIT, D1)
    guard.close()
    with pytest.raises(StorageError):
        guard.note_chain_height(6)  # closed

    fresh = SignGuard(tmp_path / "second.json")
    assert fresh.note_chain_height(0, log_exists=True) == 1  # no blocks, but a log: something was going on
    assert not fresh.authorize(1, 0, PREVOTE, D1) and fresh.authorize(2, 0, PREVOTE, D1)
    for bad in ((-1,), (True,), ("6",), (None,), (2**53,)):
        with pytest.raises(StorageError):
            fresh.note_chain_height(*bad)
    with pytest.raises(StorageError):
        fresh.note_chain_height(6, log_exists=1)  # type: ignore[arg-type]

    # a guard with a record is not held back, however old the record
    old = SignGuard(tmp_path / "old.json")
    assert old.authorize(2, 0, PREVOTE, D1)
    old.close()
    old = SignGuard(tmp_path / "old.json")
    assert old.note_chain_height(50) is None and old.authorize(51, 0, PREVOTE, D1)

    # the operator's word (a restore marker with a height) takes the place of the rule
    marked = tmp_path / "marked"
    marked.mkdir()
    write_restore_marker(marked, RestoreMarker(4, 5))
    guard = SignGuard(marked / "guard.json")
    assert guard.note_chain_height(6) is None and guard.restore_floor == 5
    assert not guard.authorize(5, 0, PREVOTE, D1) and guard.authorize(6, 0, PREVOTE, D1)
    assert SignGuard(None).note_chain_height(6) is None  # a guard in memory protects no restart anyway


def test_raise_to_only_ever_makes_the_guard_more_restrictive(tmp_path):
    path = tmp_path / "guard.json"
    guard = SignGuard(path)
    assert guard.raise_to(7, 1, PREVOTE, D1) is True
    assert SignRecord.from_obj(canonical_loads(path.read_bytes())) == SignRecord(7, 1, PREVOTE, D1)  # on disk
    assert lock_of(path).read_bytes() == SIGNED_FLAG
    assert guard.raise_to(7, 1, PREVOTE, D1) is False  # the same again
    assert guard.raise_to(7, 0, PRECOMMIT, D2) is False and guard.raise_to(6, 9, PRECOMMIT, D2) is False  # earlier
    assert guard.last == SignRecord(7, 1, PREVOTE, D1)
    with pytest.raises(StorageError, match="disagree"):
        guard.raise_to(7, 1, PREVOTE, D2)
    assert guard.last == SignRecord(7, 1, PREVOTE, D1)
    assert not guard.authorize(7, 1, PREVOTE, D2) and guard.authorize(7, 1, PREVOTE, D1)
    for bad in ((7, 1, "commit", D1), (7, -1, PREVOTE, D1), (True, 1, PREVOTE, D1), (7, 1, PREVOTE, D1[:31]), (7, 1, PREVOTE, "x")):
        with pytest.raises(StorageError):
            guard.raise_to(*bad)
    guard.close()
    with pytest.raises(StorageError):
        guard.raise_to(9, 0, PREVOTE, D1)

    # a restore marker stops signing, not remembering
    write_restore_marker(tmp_path, RestoreMarker(6))
    guard = SignGuard(path)
    assert guard.blocked_by_restore and guard.raise_to(8, 0, PRECOMMIT, D2)
    assert not guard.authorize(8, 0, PRECOMMIT, D2)
    guard.close()
    (tmp_path / RESTORE_MARKER_FILE).unlink()
    assert SignGuard(path).last == SignRecord(8, 0, PRECOMMIT, D2)

    memory = SignGuard(None)
    assert memory.raise_to(3, 0, PREVOTE, D1) and not memory.authorize(3, 0, PREVOTE, D2)
    with pytest.raises(StorageError):
        memory.raise_to(3, 0, PREVOTE, D2)


def own_records():
    """What a validator's log may hold for HEIGHT: a proposal of its own, votes, and noise."""
    proposal = sign_proposal(KEY, CHAIN, HEIGHT, 1, b"value", ID_A, -1)
    foreign = sign_proposal(OTHER, CHAIN, HEIGHT, 0, b"value", ID_B, -1)
    return [
        RoundEntered(0),
        ProposalLogged(ProposalHeader.of(foreign, ID_B)),  # accepted, not signed by us
        VoteSigned(sign_vote(KEY, CHAIN, PREVOTE, HEIGHT, 0, ID_B)),
        VoteSigned(sign_vote(KEY, CHAIN, PRECOMMIT, HEIGHT, 0, None)),
        RoundEntered(1),
        ProposalLogged(ProposalHeader.of(proposal, ID_A)),
        VoteSigned(sign_vote(KEY, CHAIN, PREVOTE, HEIGHT, 1, ID_A)),
    ]


def vote_digest(step, round_, value_id, chain_id=CHAIN, height=HEIGHT):
    return sign_digest(SIG_TAG_VOTE, vote_sign_bytes(chain_id, height, round_, step, value_id))


def test_signed_slots_are_exactly_what_the_core_would_ask_the_guard_for():
    slots = signed_slots(own_records(), CHAIN, HEIGHT, KEY.public_key)
    assert slots == (
        SignRecord(HEIGHT, 0, PREVOTE, vote_digest(PREVOTE, 0, ID_B)),
        SignRecord(HEIGHT, 0, PRECOMMIT, vote_digest(PRECOMMIT, 0, None)),
        SignRecord(HEIGHT, 1, PROPOSE, sign_digest(SIG_TAG_PROPOSAL, proposal_sign_bytes(CHAIN, HEIGHT, 1, ID_A, -1))),
        SignRecord(HEIGHT, 1, PREVOTE, vote_digest(PREVOTE, 1, ID_A)),
    )
    assert signed_slots([], CHAIN, HEIGHT, KEY.public_key) == ()
    assert signed_slots(own_records(), CHAIN, HEIGHT, THIRD.public_key) == ()  # nothing of THIRD's
    # the digests depend on the chain: the same log read for another chain names other messages
    assert {slot.digest for slot in signed_slots(own_records(), "other-chain", HEIGHT, KEY.public_key)}.isdisjoint(
        slot.digest for slot in slots
    )
    with pytest.raises(StorageError, match="another height"):
        signed_slots(own_records(), CHAIN, HEIGHT + 1, KEY.public_key)
    twice = own_records() + [VoteSigned(sign_vote(KEY, CHAIN, PREVOTE, HEIGHT, 1, ID_B))]
    with pytest.raises(StorageError, match="two signatures"):
        signed_slots(twice, CHAIN, HEIGHT, KEY.public_key)
    assert signed_slots(own_records() + own_records(), CHAIN, HEIGHT, KEY.public_key) == slots  # the same twice is one


@pytest.mark.parametrize("behind", range(5))
def test_a_guard_older_than_the_log_is_raised_to_the_log_and_never_lowered(tmp_path, behind):
    """The guard file is put back to each earlier state in turn (0: no file at all)."""
    slots = signed_slots(own_records(), CHAIN, HEIGHT, KEY.public_key)
    guard = SignGuard(tmp_path / "guard.json")
    for slot in slots[:behind]:
        assert guard.authorize(slot.height, slot.round, slot.step, slot.digest)
    newest = slots[-1]
    assert reconcile_sign_guard(guard, own_records(), CHAIN, HEIGHT, KEY.public_key) == newest == guard.last
    guard.close()
    guard = SignGuard(tmp_path / "guard.json")
    assert guard.last == newest  # durably
    for slot in slots:  # every slot the log shows as signed is closed to anything else
        assert not guard.authorize(slot.height, slot.round, slot.step, D2)
    assert not guard.authorize(HEIGHT, 0, PREVOTE, vote_digest(PREVOTE, 0, ID_B))  # even the same: it is behind
    assert guard.authorize(newest.height, newest.round, newest.step, newest.digest)  # the last one again: harmless
    assert reconcile_sign_guard(guard, own_records(), CHAIN, HEIGHT, KEY.public_key) == newest  # idempotent


def test_reconciling_never_lowers_a_guard_and_refuses_a_contradiction(tmp_path):
    ahead = SignGuard(tmp_path / "ahead.json")
    assert ahead.authorize(HEIGHT, 4, PRECOMMIT, D1) and ahead.authorize(HEIGHT + 1, 0, PREVOTE, D1)
    assert reconcile_sign_guard(ahead, own_records(), CHAIN, HEIGHT, KEY.public_key) == SignRecord(HEIGHT + 1, 0, PREVOTE, D1)

    for round_, step in ((0, PREVOTE), (0, PRECOMMIT), (1, PROPOSE), (1, PREVOTE)):
        guard = SignGuard(tmp_path / f"{round_}{step}.json")
        assert guard.authorize(HEIGHT, round_, step, D2)  # not what the log holds for this slot
        with pytest.raises(StorageError, match="disagree"):
            reconcile_sign_guard(guard, own_records(), CHAIN, HEIGHT, KEY.public_key)
        assert guard.last == SignRecord(HEIGHT, round_, step, D2)  # and nothing was changed

    empty = SignGuard(tmp_path / "empty.json")
    assert reconcile_sign_guard(empty, [RoundEntered(0)], CHAIN, HEIGHT, KEY.public_key) is None
    with pytest.raises(StorageError):
        reconcile_sign_guard(None, own_records(), CHAIN, HEIGHT, KEY.public_key)  # type: ignore[arg-type]


def test_a_real_log_rebuilds_a_lost_guard_before_anything_is_signed(tmp_path):
    """End to end with ``ConsensusCore`` (not edited): a validator prevotes and precommits V1,
    crashes, and its guard directory is lost.  The core alone brings the guard up to date
    only when it sends again; reconciling does it before the core is even built."""
    bench = CoreBench()
    disk = WalDisk(tmp_path, bench, 1)
    locked_in_round_zero(bench, disk)
    before = SignGuard(disk.guard_path).last
    assert before == SignRecord(CORE_HEIGHT, 0, PRECOMMIT, digest_of_vote(PRECOMMIT, 0, V1))
    disk.guard_path.unlink()
    lock_of(disk.guard_path).unlink()

    lost = SignGuard(disk.guard_path)
    assert lost.would_allow(CORE_HEIGHT, 0, PRECOMMIT, digest_of_vote(PRECOMMIT, 0, V2))  # the hazard
    log = WriteAheadLog(disk.wal_path)
    records = log.begin(CORE_CHAIN, CORE_HEIGHT, bench.pk(1))
    assert reconcile_sign_guard(lost, records, CORE_CHAIN, CORE_HEIGHT, bench.pk(1)) == before
    assert not lost.authorize(CORE_HEIGHT, 0, PRECOMMIT, digest_of_vote(PRECOMMIT, 0, V2))
    assert not lost.authorize(CORE_HEIGHT, 0, PREVOTE, digest_of_vote(PREVOTE, 0, V2))
    # and the core starts from the reconciled pair exactly as from the original one
    reborn = bench.core(1, wal=log, sign_guard=lost)
    assert lock_state(reborn) == (0, PRECOMMIT, 0, V1, 0, V1)
    assert [message.type for message in sent(reborn.start())] == [PREVOTE, PRECOMMIT]  # the same votes again
    assert lost.last == before
    log.close()


def test_replaying_a_log_is_idempotent(tmp_path):
    """Q1.  Reading a log changes neither the log nor what the next reader gets, in the file
    and in the core built from it."""
    path = tmp_path / "wal"
    data = build_log(path, small_records())
    for _ in range(3):
        log = WriteAheadLog(path)
        assert list(log.begin(CHAIN, HEIGHT, KEY.public_key)) == small_records()
        assert list(log.begin(CHAIN, HEIGHT, KEY.public_key)) == small_records()  # begun twice: read again
        log.close()
        assert path.read_bytes() == data

    bench = CoreBench()
    disk = WalDisk(tmp_path, bench, 1)
    locked_in_round_zero(bench, disk)
    states, files = [], []
    for _ in range(3):
        core = disk.boot()
        states.append(lock_state(core))
        core.start()
        disk.crash()
        files.append(disk.wal_path.read_bytes())
    assert states == [(0, PRECOMMIT, 0, V1, 0, V1)] * 3
    assert files[0] == files[1] == files[2]  # sending again what is logged adds nothing to the log


# ==============================================================================
# 7. The Merkle state (medivote/chain/state.py: read and attacked, not edited)
# ==============================================================================

from medivote.chain.state import State, StateProof  # noqa: E402
from medivote.codec import tagged_hash  # noqa: E402
from medivote.crypto.merkle import EMPTY_ROOT  # noqa: E402


def slow_root(pairs):
    """The root as the module documentation defines it, computed the slow and obvious way:
    leaves ``canonical_bytes([key, value])`` in key order, split at the largest power of two."""
    hashes = [tagged_hash("medivote/merkle/leaf", canonical_bytes([key, pairs[key]])) for key in sorted(pairs)]
    if not hashes:
        return EMPTY_ROOT

    def top(part):
        if len(part) == 1:
            return part[0]
        split = 1
        while split * 2 < len(part):
            split *= 2
        return tagged_hash("medivote/merkle/node", top(part[:split]), top(part[split:]))

    return tagged_hash("medivote/merkle/root", len(hashes).to_bytes(8, "big"), top(hashes))


def state_of(pairs):
    state = State()
    for key, value in pairs.items():
        state.set(key, value)
    return state


@pytest.mark.parametrize("size", [1, 2, 3, 5, 8])
def test_no_state_proof_passes_for_another_key_value_position_or_tree_size(size):
    """Every proof of a small state, re-labelled in every way: another key (present or absent),
    another value, every position, every tree size.  Only the original statement verifies, and
    only under the root of exactly this state."""
    pairs = {f"k/{i:02d}": {"n": i} for i in range(size)}
    state = state_of(pairs)
    root = state.root()
    assert root == slow_root(pairs)
    keys = list(pairs) + ["k/", "k/99", 'k/00","x']  # the last three are absent
    values = [canonical_bytes(value) for value in pairs.values()] + [canonical_bytes({"n": -1}), b"null"]
    other_roots = [slow_root({**pairs, "k/zz": 1}), slow_root({k: v for k, v in pairs.items() if k != "k/00"}), EMPTY_ROOT]
    other_roots.append(slow_root({**pairs, "k/00": {"n": "changed"}}))
    accepted = 0
    for key in pairs:
        proof = state.proof(key)
        assert proof.verify(root) and (proof.key, proof.decoded_value(), proof.size) == (key, pairs[key], size)
        assert not any(proof.verify(other) for other in other_roots)
        for claimed_key in keys:
            for claimed_value in values:
                for index in range(size + 2):
                    for claimed_size in range(size + 3):
                        forged = StateProof(claimed_key, claimed_value, index, claimed_size, proof.path)
                        if forged.verify(root):
                            accepted += 1
                            assert forged == proof
    assert accepted == size  # each proof verified exactly once: as itself
    for absent in keys[size:]:
        assert state.proof(absent) is None  # there are no proofs of absence, and none can be made up above


def test_state_forks_commits_and_snapshots_against_a_slow_model():
    """Random writes through a base, forks and forks of forks, with the root asked for at
    every level in between (which fills the caches a commit hands on).  Every state must
    equal a plain dict kept beside it, and its root the slow root of that dict."""
    rng = random.Random(20261216)
    keys = [f"a/{i}" for i in range(7)] + [f"b/{i}" for i in range(5)]
    for trial in range(30):
        base, model = State(), {}
        for step in range(40):
            layers = [(base, model)]
            for _ in range(rng.randrange(0, 3)):
                layers.append((layers[-1][0].fork(), dict(layers[-1][1])))
            for state, mirror in layers[1:] if len(layers) > 1 else layers:
                for _ in range(rng.randrange(0, 4)):
                    key = rng.choice(keys)
                    if rng.random() < 0.3:
                        state.delete(key)
                        mirror.pop(key, None)
                    else:
                        value = [rng.randrange(4), {"x": rng.choice(keys)}]
                        state.set(key, value)
                        mirror[key] = value
                    for later in layers[layers.index((state, mirror)) + 1 :]:
                        later[1].clear()
                        later[1].update(mirror)  # forks read through: rebuilt below
                if rng.random() < 0.6:
                    assert state.root() == slow_root(mirror)
            # commit from the innermost fork outwards, or drop everything
            if len(layers) > 1 and rng.random() < 0.7:
                for index in range(len(layers) - 1, 0, -1):
                    child, child_model = layers[index]
                    child.commit_into_parent()
                    layers[index - 1][1].clear()
                    layers[index - 1][1].update(child_model)
                    assert child.root() == layers[index - 1][0].root() == slow_root(child_model)
            assert base.root() == slow_root(model), (trial, step)
            assert dict(base.iter_prefix("")) == model and len(base) == len(model)
            loaded = State.from_snapshot(base.to_snapshot())
            assert loaded.root() == base.root() and loaded.to_snapshot() == base.to_snapshot()


def test_state_fork_commit_snapshot_and_proofs_share_nothing_that_can_change():
    base = state_of({"a": [1, 2], "b": {"n": 1}, "c": "x"})
    fork = base.fork()
    fork.set("b", {"n": 2})
    fork.set("d", [0])
    fork_root = fork.root()  # the fork now holds the finished tree, which the commit hands to the base
    proof_b = fork.proof("b")
    snapshot = fork.to_snapshot()
    fork.commit_into_parent()
    committed = {"a": [1, 2], "b": {"n": 2}, "c": "x", "d": [0]}
    assert base.root() == fork_root == slow_root(committed)

    # the fork goes on: nothing it does shows in the base (or in what the base handed out)
    fork.set("a", "changed in the fork")
    fork.delete("d")
    fork.set("e", 5)
    assert fork.root() == slow_root({"a": "changed in the fork", "b": {"n": 2}, "c": "x", "e": 5})
    assert base.root() == slow_root(committed) and dict(base.iter_prefix("")) == committed
    assert base.to_snapshot() == snapshot and base.proof("b") == proof_b and proof_b.verify(base.root())
    for key in committed:
        assert base.proof(key).verify(slow_root(committed))

    # the base goes on: a proof and a snapshot taken earlier stay what they were
    base.set("b", {"n": 3})
    base.delete("a")
    assert proof_b.verify(fork_root) and not proof_b.verify(base.root())
    assert State.from_snapshot(snapshot).root() == fork_root
    assert base.root() == slow_root({"b": {"n": 3}, "c": "x", "d": [0]})

    # values go in and come out as copies
    value = {"list": [1, 2, 3]}
    base.set("v", value)
    value["list"].append(4)
    got = base.get("v")
    got["list"].clear()
    for _, item in base.iter_prefix("v"):
        item["list"].append("x")
    assert base.get("v") == {"list": [1, 2, 3]}

    # a state loaded from a snapshot and its source are two states
    first = State.from_snapshot(snapshot)
    second = State.from_snapshot(snapshot)
    first.set("b", "first only")
    first.root()
    assert second.root() == fork_root and second.get("b") == {"n": 2}
    # two forks of one base do not see each other, before or after one of them is dropped
    left, right = second.fork(), second.fork()
    left.set("x", 1)
    right.set("y", 2)
    assert left.root() == slow_root({**committed, "x": 1}) and right.root() == slow_root({**committed, "y": 2})
    assert not right.has("x") and not left.has("y") and second.root() == fork_root


# ==============================================================================
# 8. Hostile storage and wrong key shares, through the node's own entry points
# ==============================================================================

from medivote.backup.chain import recover_backup_key, split_backup_key  # noqa: E402
from medivote.backup.secretshare import share_from_text, share_to_text  # noqa: E402

from .test_backup_manager import TRUSTED as BACKUP_TRUSTED  # noqa: E402
from .test_backup_review import make_share, parse_share  # noqa: E402


def everything_under(root):
    return sorted(str(path.relative_to(root)) for path in root.rglob("*"))


def test_restore_node_writes_nothing_for_an_archive_it_cannot_trust(tmp_path, net, chain):
    """Q4.  Storage that returns a cut, altered or foreign archive, and an archive signed by a
    key this node does not trust: ``restore_node`` raises, and neither the destination nor a
    restore marker nor a stray file appears anywhere."""
    node = Node(tmp_path, net, chain)
    report = backup_node(node.manager(), node.data)
    good = (node.directories["a"] / report.object_name).read_bytes()
    target = tmp_path / "restored"
    quiet = everything_under(node.work) + everything_under(node.system_temp)

    def refused(**overrides):
        with pytest.raises(BackupError):
            restore_node(node.manager(**overrides), target, net.genesis)
        assert not os.path.lexists(target)
        assert everything_under(node.work) + everything_under(node.system_temp) == quiet

    # signed by a key that is not trusted here (the archive itself is intact)
    stranger = SigningKey(b"\x77" * 32).public_key
    assert stranger not in BACKUP_TRUSTED
    refused(trusted_signers=[stranger])
    # the wrong backup key
    refused(key=bytes(32))

    def everywhere(data):
        for directory in node.directories.values():
            (directory / report.object_name).write_bytes(data)

    cuts = sorted({0, 1, 16, len(good) // 3, len(good) // 2, len(good) - 33, len(good) - 1})
    for cut in cuts:  # truncated at the start, in the header, in the middle and one byte short
        everywhere(good[:cut])
        refused()
    for position in (5, len(good) // 2, len(good) - 5):  # one flipped bit
        changed = bytearray(good)
        changed[position] ^= 0x10
        everywhere(bytes(changed))
        refused()
    everywhere(good + good)  # a duplicate of everything appended
    refused()
    everywhere(good + b"\x00" * 4096)  # larger than it says
    refused()

    # one honest copy among damaged ones is enough, and the damage is reported
    everywhere(good[: len(good) // 2])
    (node.directories["c"] / report.object_name).write_bytes(good)
    result = restore_node(node.manager(), target, net.genesis)
    assert result.destination == "c" and len(result.failures) == 2 and result.chain.height == 6
    assert (target / RESTORE_MARKER_FILE).exists()  # and what was restored cannot sign yet
    # ... and a second restore into it is refused: the directory now holds something
    with pytest.raises(BackupError):
        restore_node(node.manager(), target, net.genesis)


def test_backup_key_shares_rebuild_the_key_at_the_threshold_or_fail_loudly():
    """Fewer shares than the threshold never give a key; a share that is wrong (mistyped, from
    another split, or altered with a correct checksum) gives an error, never another key."""
    import itertools

    key = bytes(range(1, 33))
    other_key = bytes(range(101, 133))
    for threshold, count in ((2, 3), (3, 5)):
        shares = split_backup_key(key, threshold, count)
        foreign = split_backup_key(other_key, threshold, count)
        again = split_backup_key(key, threshold, count)  # the same key, split another time
        for size in range(0, count + 1):
            for subset in itertools.combinations(range(count), size):
                chosen = [shares[i] for i in subset]
                if size < threshold:
                    with pytest.raises(BackupError):
                        recover_backup_key(chosen)
                    continue
                assert recover_backup_key(chosen) == key
                for victim in range(size):  # one share of the subset is wrong, in three ways
                    raw = share_from_text(chosen[victim])
                    set_id, stated, index, payload = parse_share(raw)
                    damaged = bytearray(payload)
                    damaged[victim % len(payload)] ^= 0x01
                    wrong = [
                        share_to_text(make_share(set_id, stated, index, bytes(damaged))),  # checksum is right
                        foreign[subset[victim]],
                        again[subset[victim]],
                        chosen[victim][:-1] + ("a" if chosen[victim][-1] != "a" else "b"),  # mistyped
                    ]
                    for bad in wrong:
                        attempt = list(chosen)
                        attempt[victim] = bad
                        try:
                            rebuilt = recover_backup_key(attempt)
                        except BackupError:
                            continue
                        raise AssertionError(f"a wrong share was accepted and gave {'the' if rebuilt == key else 'ANOTHER'} key")


# ==============================================================================
# 9. Nothing leaves the validator before it is on disk (with the real core)
# ==============================================================================

from medivote.chain.consensus.messages import Proposal  # noqa: E402
from medivote.chain.consensus.wal import record_from_obj  # noqa: E402



def decode_log(data):
    """The records in ``data``, read without ``WriteAheadLog``: whole lines only, header skipped."""
    lines = data.split(b"\n")[:-1]
    return [record_from_obj(canonical_loads(line[65:])) for line in lines[1:]]


def own_messages(actions, me):
    out = []
    for message in sent(actions):
        if isinstance(message, Vote) and message.validator == me:
            out.append(VoteSigned(message))
        elif isinstance(message, Proposal) and message.proposer == me:
            out.append(message)
    return out


def play(bench, core):
    """A validator's height, one message at a time: start, the proposal of round 0 (it
    prevotes), a quorum of prevotes (it locks and precommits), then the skip to round 1 (it
    is that round's proposer: it proposes its locked value and prevotes).  Each step is a
    callable that returns the actions of one call into the core."""
    return [
        core.start,
        lambda: core.on_proposal(bench.proposal(0, V1)),
        lambda: core.on_vote(bench.prevote(0, 0, V1)),
        lambda: core.on_vote(bench.prevote(2, 0, V1)),
        lambda: core.on_vote(bench.precommit(2, 1, None)),
        lambda: core.on_vote(bench.precommit(3, 1, None)),
    ]


def test_every_released_message_was_synced_to_the_log_and_the_guard_first(tmp_path, monkeypatch):
    """Q1 "is anything acted on before it is durable".  The file contents are captured at every
    fsync of the log; when the core hands a message of its own to the caller, the message
    must be in the last *synced* contents (not merely written), and the guard file must
    already be at that slot or beyond."""
    bench = CoreBench()
    disk = WalDisk(tmp_path, bench, 1)
    me = bench.pk(1)
    core = disk.boot()
    identity = os.stat(disk.wal_path)
    synced = [b""]
    real_fsync = os.fsync

    def fsync(fd):
        real_fsync(fd)
        info = os.fstat(fd)
        if (info.st_dev, info.st_ino) == (identity.st_dev, identity.st_ino):
            synced[0] = disk.wal_path.read_bytes()

    monkeypatch.setattr(wal_module.os, "fsync", fsync)
    released = 0
    for step in play(bench, core):
        actions = step()
        durable = decode_log(synced[0])
        guard_record = SignRecord.from_obj(canonical_loads(disk.guard_path.read_bytes())) if disk.guard_path.exists() else None
        for message in own_messages(actions, me):
            released += 1
            if isinstance(message, VoteSigned):
                assert message in durable
                slot = (message.vote.height, message.vote.round, message.vote.type)
            else:
                assert any(isinstance(r, ProposalLogged) and r.header.signature == message.signature for r in durable)
                slot = (message.height, message.round, PROPOSE)
            assert guard_record is not None
            order = {PROPOSE: 0, PREVOTE: 1, PRECOMMIT: 2}
            assert guard_record.position() >= (slot[0], slot[1], order[slot[2]])
    assert released >= 4  # prevote and precommit in round 0, proposal and prevote in round 1
    assert synced[0] == disk.wal_path.read_bytes()  # nothing was written after the last sync
    disk.crash()


@pytest.mark.parametrize("failure", ["write", "fsync"])
def test_a_disk_that_fills_up_at_any_write_stops_the_validator_instead_of_signing_unlogged(tmp_path, monkeypatch, failure):
    """Q1 "what does a full disk do".  The log's k-th write (or sync) fails, for every k the
    script reaches.  From then on the validator hands out nothing of its own, and everything
    it handed out before is in the log on disk."""
    reached = 0
    for fail_at in range(1, 40):
        directory = tmp_path / f"{failure}-{fail_at}"
        directory.mkdir()
        bench = CoreBench()
        disk = WalDisk(directory, bench, 1)
        me = bench.pk(1)
        core = disk.boot()
        identity = os.stat(disk.wal_path)
        calls = [0]
        real = getattr(os, failure)

        def failing(fd, *args, _real=real, _identity=identity, _calls=calls, _at=fail_at):
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino) == (_identity.st_dev, _identity.st_ino):
                _calls[0] += 1
                if _calls[0] >= _at:
                    raise OSError(errno.ENOSPC, "No space left on device")
            return _real(fd, *args)

        monkeypatch.setattr(wal_module.os, failure, failing)
        before, after = [], []
        try:
            for step in play(bench, core):
                had_failed = core.wal_failed  # a call in which the log fails may release what it logged before that
                (after if had_failed else before).extend(own_messages(step(), me))
        finally:
            monkeypatch.undo()
        if not core.wal_failed:
            break  # the script ends before the k-th write: every write has had its turn
        reached += 1
        assert after == [], f"signed and released after the log failed at {failure} {fail_at}"
        logged = decode_log(disk.wal_path.read_bytes())
        for message in before:
            if isinstance(message, VoteSigned):
                assert message in logged
            else:
                assert any(isinstance(r, ProposalLogged) and r.header.signature == message.signature for r in logged)
        # the failure sticks: nothing more is signed even though the disk works again
        assert own_messages(bench.feed(core, bench.prevote(0, 1, None), bench.prevote(2, 1, None), bench.prevote(3, 1, None)), me) == []
        disk.crash()
    assert reached >= 3


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
def test_a_fifo_at_the_guards_temporary_name_neither_blocks_nor_becomes_the_record(tmp_path):
    """The guard writes ``<file>.tmp`` and renames it.  A named pipe planted there used to make
    ``authorize`` wait for a reader for ever (and with a reader, the pipe became the record)."""
    path = tmp_path / "guard.json"
    guard = SignGuard(path)
    assert guard.authorize(5, 0, PREVOTE, D1)
    os.mkfifo(str(path) + ".tmp")
    reader = os.open(str(path) + ".tmp", os.O_RDONLY | os.O_NONBLOCK)  # with a reader the open succeeds
    try:
        with pytest.raises(StorageError):
            guard.authorize(5, 0, PRECOMMIT, D1)
    finally:
        os.close(reader)
    assert stat.S_ISREG(os.lstat(path).st_mode) and guard.last == SignRecord(5, 0, PREVOTE, D1)
    os.mkfifo(str(path) + ".tmp") if not os.path.lexists(str(path) + ".tmp") else None
    with pytest.raises(StorageError):  # without a reader: an error at once, not a wait
        guard.authorize(5, 0, PRECOMMIT, D1)
    assert guard.authorize(5, 0, PRECOMMIT, D1)  # the pipe was cleared away with the failed attempt
    assert SignGuard(path).last == SignRecord(5, 0, PRECOMMIT, D1)


# ==============================================================================
# 10. What the driver does not do yet (chain/driver.py is not ours to edit)
# ==============================================================================


def solo_chain(tmp_path, height=3):
    from .test_chain_app import Toy
    from .test_chain_driver import Bench as DriverBench
    from .test_chain_driver import Solo

    toy = Toy(n=1)
    bench = DriverBench(tmp_path)
    run = Solo(bench.driver(toy), bench.clock, toy).grow(height)
    bench.close(run.driver)

    def restart(prepare=None):
        """Build a new driver over the same directory and start it; what it signed at once."""
        from medivote.chain.consensus import Broadcast

        driver = bench.driver(toy)
        try:
            if prepare is not None:
                prepare(driver)
            return [action for action in driver.start() if isinstance(action, Broadcast)]
        finally:
            bench.close(driver)

    restart.toy = toy  # type: ignore[attr-defined]
    return bench, restart


def test_what_the_driver_would_get_from_telling_the_guard_about_its_blocks(tmp_path):
    """The whole guard directory of a validator is lost; its blocks are not.  With one call
    (which ``ChainDriver`` does not make yet) the validator sits out the height it may have
    signed at instead of signing it again."""
    bench, restart = solo_chain(tmp_path)
    try:
        shutil.rmtree(tmp_path / "node" / "guard")

        def tell(driver):
            assert driver._guard.note_chain_height(driver.store.height) == driver.store.height + 1

        assert restart(tell) == []
    finally:
        for store in bench.stores:
            store.close()


@pytest.mark.xfail(
    strict=True,
    reason="chain/driver.py does not call SignGuard.note_chain_height (nor wal.reconcile_sign_guard): "
    "a validator whose guard directory is lost while its blocks survive starts afresh and signs "
    "the height it may already have signed at",
)
def test_the_driver_treats_a_lost_guard_directory_as_dangerous(tmp_path):
    bench, restart = solo_chain(tmp_path)
    try:
        shutil.rmtree(tmp_path / "node" / "guard")
        assert restart() == []
    finally:
        for store in bench.stores:
            store.close()


def test_the_driver_does_not_start_a_validator_whose_guard_record_alone_is_gone(tmp_path):
    """The record file is deleted and the rest of the guard directory is still there: this the
    guard notices without help, so the unedited driver refuses to come up as a fresh signer."""
    bench, restart = solo_chain(tmp_path)
    try:
        records = [path for path in (tmp_path / "node" / "guard").iterdir() if path.name.endswith(".json")]
        assert len(records) == 1
        records[0].unlink()
        with pytest.raises(StorageError, match="missing although this guard has signed"):
            bench.driver(restart.toy)
    finally:
        for store in bench.stores:
            store.close()


def test_the_order_a_node_should_use_reconcile_from_the_log_then_tell_the_height(tmp_path):
    """What ``ChainDriver`` is asked to do when it opens a guard (see the report): first
    ``reconcile_sign_guard`` with the log of the height it is about to work on, then
    ``note_chain_height``.  A lost guard is then rebuilt exactly where the log shows
    signatures, and sits out one height where it shows none."""
    records = own_records()  # the log of HEIGHT; the block store ends at HEIGHT - 1
    newest = signed_slots(records, CHAIN, HEIGHT, KEY.public_key)[-1]

    rebuilt = SignGuard(tmp_path / "rebuilt.json")
    assert reconcile_sign_guard(rebuilt, records, CHAIN, HEIGHT, KEY.public_key) == newest
    assert rebuilt.note_chain_height(HEIGHT - 1, log_exists=True) is None  # it has its record again
    assert rebuilt.authorize(newest.height, newest.round, newest.step, newest.digest)  # the logged vote, again
    assert not rebuilt.authorize(newest.height, newest.round, newest.step, D2)
    assert rebuilt.authorize(HEIGHT, 2, PREVOTE, D1)  # and the height goes on

    silent = SignGuard(tmp_path / "silent.json")
    assert reconcile_sign_guard(silent, [RoundEntered(0)], CHAIN, HEIGHT, KEY.public_key) is None
    assert silent.note_chain_height(HEIGHT - 1, log_exists=True) == HEIGHT
    assert not silent.authorize(HEIGHT, 0, PREVOTE, D1) and silent.authorize(HEIGHT + 1, 0, PREVOTE, D1)


def test_write_ahead_logs_in_the_data_directory_go_into_a_backup_like_any_file(tmp_path, net, chain):
    """With the log on by default a validator's data directory holds ``wal-<key>-<height>.log``
    files next to its guard.  They are not mistaken for key material (a backup that refused
    them would refuse every validator), and they come back byte for byte, under the marker."""
    node = Node(tmp_path, net, chain)
    consensus = node.data / "consensus"
    consensus.mkdir()
    names = [f"wal-{KEY.public_key.hex()}-{height:012d}.log" for height in (7, 8)]
    contents = [build_log(consensus / names[0], small_records()), build_log(consensus / names[1], [])]
    torn = consensus / f"wal-{KEY.public_key.hex()}-{9:012d}.log"
    torn.write_bytes(contents[0][:40])  # a log whose first line was being written when the node died
    report = backup_node(node.manager(), node.data)
    assert report.key_files == ("keys/validator.json",)
    restored = tmp_path / "restored"
    restore_node(node.manager(), restored, net.genesis)
    for name, content in zip(names, contents):
        assert (restored / "consensus" / name).read_bytes() == content
    assert (restored / "consensus" / torn.name).read_bytes() == contents[0][:40]
    assert list(begin(restored / "consensus" / names[0])) == small_records()
    assert SignGuard(restored / "consensus" / "guard.json").blocked_by_restore
