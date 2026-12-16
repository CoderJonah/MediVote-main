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
    assert synced == ["file", "dir"]
    assert guard.authorize(5, 0, PREVOTE, D1) and synced == ["file", "dir"]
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
