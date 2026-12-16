import calendar
import os
import re
import shutil
import tempfile
from pathlib import Path

import pytest

from medivote.backup import manager as manager_module
from medivote.backup import recover_secret, split_secret
from medivote.backup.archive import ArchiveInfo, read_archive_info, verify_archive
from medivote.backup.destinations import LocalDirectoryDestination
from medivote.backup.manager import (
    BackupFailed,
    BackupManager,
    BackupRecord,
    BackupReport,
    CopyStatus,
    PruneFailed,
    RestoreReport,
    RetentionPolicy,
    archive_object_name,
    select_kept,
)
from medivote.crypto.sigs import SigningKey
from medivote.errors import BackupError

KEY = bytes(range(32))
OTHER_KEY = bytes(range(1, 33))
SIGNER = SigningKey(b"\x07" * 32)
OTHER_SIGNER = SigningKey(b"\x08" * 32)
TRUSTED = [SIGNER.public_key]
HOUR = 3_600_000
DAY = 24 * HOUR
MONDAY = calendar.timegm((2026, 11, 23, 0, 0, 0)) * 1000  # 2026-11-23 was a Monday
NAME = re.compile(r"medivote-\d{8}T\d{6}Z-[0-9a-f]{8}\.mvbak")


class FakeClock:
    def __init__(self, now_ms):
        self.now = now_ms

    def __call__(self):
        return self.now


class Wrapped:
    """A real destination whose operations can be made to fail, to corrupt, or to lie."""

    def __init__(self, inner, scratch):
        self.inner = inner
        self.name = inner.name
        self.scratch = scratch
        self.fail = set()
        self.error = RuntimeError("the network is down")
        self.corrupt_puts = False
        self.serve_instead = None
        self.calls = []

    def _enter(self, operation, *details):
        self.calls.append((operation, *details))
        if operation in self.fail:
            raise self.error

    def put(self, object_name, source_path):
        self._enter("put", object_name)
        if self.corrupt_puts:
            data = bytearray(Path(source_path).read_bytes())
            data[len(data) // 2] ^= 0x01
            damaged = self.scratch / "damaged-upload"
            damaged.write_bytes(data)
            source_path = damaged
        self.inner.put(object_name, source_path)

    def get(self, object_name, dest_path):
        self._enter("get", object_name)
        if self.serve_instead is not None:
            shutil.copyfile(self.serve_instead, dest_path)
            return
        self.inner.get(object_name, dest_path)

    def list(self):
        self._enter("list")
        return self.inner.list()

    def delete(self, object_name):
        self._enter("delete", object_name)
        self.inner.delete(object_name)

    def exists(self, object_name):
        self._enter("exists", object_name)
        return self.inner.exists(object_name)


class MemoryDestination:
    """The protocol does not need a directory: an object store kept in a dict."""

    def __init__(self, name):
        self.name = name
        self.objects = {}

    def put(self, object_name, source_path):
        self.objects[object_name] = Path(source_path).read_bytes()

    def get(self, object_name, dest_path):
        if object_name not in self.objects:
            raise BackupError(f"{self.name}: no such object {object_name}")
        Path(dest_path).write_bytes(self.objects[object_name])

    def list(self):
        return list(self.objects)  # in no particular order, and whatever is in there

    def delete(self, object_name):
        del self.objects[object_name]

    def exists(self, object_name):
        return object_name in self.objects


class Env:
    def __init__(self, tmp_path):
        self.tmp = tmp_path
        self.source = tmp_path / "data"
        self.work = tmp_path / "work"
        self.system_temp = tmp_path / "system-temp"
        self.scratch = tmp_path / "scratch"
        for directory in (self.source, self.work, self.scratch):
            directory.mkdir()
        self.directories = {}
        self.destinations = []
        for name in "abc":
            self.directories[name] = tmp_path / f"dest-{name}"
            self.directories[name].mkdir()
            self.destinations.append(Wrapped(LocalDirectoryDestination(name, self.directories[name]), self.scratch))
        self.a, self.b, self.c = self.destinations
        self.clock = FakeClock(MONDAY)
        self.write_source(1)

    def write_source(self, generation):
        shutil.rmtree(self.source)
        (self.source / "blocks").mkdir(parents=True)
        (self.source / "blocks" / "000001.blk").write_bytes(b"block one " * 200)
        (self.source / "blocks" / "latest").write_bytes(f"generation {generation}".encode())
        (self.source / "config.json").write_bytes(b'{"chain_id":"test"}')
        (self.source / "empty").mkdir()

    def manager(self, **overrides):
        arguments = dict(
            destinations=self.destinations,
            key=KEY,
            signer=SIGNER,
            trusted_signers=TRUSTED,
            clock=self.clock,
            work_dir=self.work,
        )
        arguments.update(overrides)
        return BackupManager(**arguments)

    def stored(self, name):
        return sorted(os.listdir(self.directories[name]))

    def path(self, name, object_name):
        return self.directories[name] / object_name

    def backup_at(self, manager, when, generation=None):
        self.clock.now = when
        if generation is not None:
            self.write_source(generation)
        return manager.backup(self.source).object_name

    def assert_no_litter(self):
        assert os.listdir(self.work) == [] and os.listdir(self.system_temp) == []


@pytest.fixture(autouse=True)
def system_temp_under_tmp_path(tmp_path, monkeypatch):
    """Whatever falls back to the system temporary directory still lands inside tmp_path."""
    (tmp_path / "system-temp").mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "system-temp"))


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path)


def tree_of(root):
    found = {}
    for current, directories, files in os.walk(root):
        relative = os.path.relpath(current, root)
        prefix = "" if relative == "." else relative + "/"
        for name in directories:
            found[prefix + name] = None
        for name in files:
            found[prefix + name] = Path(current, name).read_bytes()
    return found


def flip(path, position=None):
    data = bytearray(path.read_bytes())
    data[len(data) // 2 if position is None else position] ^= 0x01
    path.write_bytes(data)


def generation(root):
    return (Path(root) / "blocks" / "latest").read_bytes().decode()


# -- backup ------------------------------------------------------------------


def test_backup_to_three_destinations(env):
    env.clock.now = 1_700_000_000_123
    report = env.manager().backup(env.source, "before upgrade")
    assert isinstance(report, BackupReport) and isinstance(report.info, ArchiveInfo)
    assert report.ok and report.verified_copies == 3 and report.required_copies == 2 and report.failures == ()
    assert [copy.destination for copy in report.copies] == ["a", "b", "c"]
    assert all(copy.ok and copy.error == "" and copy.info == report.info for copy in report.copies)
    assert report.info.label == "before upgrade" and report.info.created_ms == 1_700_000_000_123
    assert report.info.signer == SIGNER.public_key and report.info.file_count == 3
    assert report.object_name == f"medivote-20231114T221320Z-{report.info.archive_id[:4].hex()}.mvbak"
    assert report.object_name == archive_object_name(report.info) and NAME.fullmatch(report.object_name)
    contents = set()
    for name in "abc":
        assert env.stored(name) == [report.object_name]
        contents.add(env.path(name, report.object_name).read_bytes())
        assert verify_archive(env.path(name, report.object_name), key=KEY, trusted_signers=TRUSTED) == report.info
    assert len(contents) == 1  # created once, the same bytes everywhere
    for destination in env.destinations:  # written, then read back
        assert [call[0] for call in destination.calls] == ["put", "get"]
    env.assert_no_litter()


def test_object_names_sort_by_time(env):
    manager = env.manager()
    names = [env.backup_at(manager, when) for when in (MONDAY, MONDAY + 1000, MONDAY + DAY, MONDAY + 400 * DAY)]
    assert names == sorted(names) and len(set(names)) == 4
    info = read_archive_info(env.path("a", names[0]), trusted_signers=TRUSTED)
    assert archive_object_name(info) == names[0]
    zero = ArchiveInfo(b"\xab" * 32, "", 0, b"", 0, 0, b"")
    assert archive_object_name(zero) == "medivote-19700101T000000Z-abababab.mvbak"
    last = ArchiveInfo(b"\x01" * 32, "", 253_402_300_799_999, b"", 0, 0, b"")
    assert archive_object_name(last) == "medivote-99991231T235959Z-01010101.mvbak"
    assert manager_module._name_time_ms(archive_object_name(last)) == 253_402_300_799_000
    assert manager_module._name_time_ms(names[0]) == MONDAY
    for not_a_backup in (
        "medivote-20261340T000000Z-abababab.mvbak",  # no such date
        "medivote-20261123T250000Z-abababab.mvbak",
        "medivote-20261123T000000Z-ABABABAB.mvbak",
        "medivote-20261123T000000Z-abababab.mvbak.tmp",
        "medivote-20261123T000000-abababab.mvbak",
        "x" + names[0],
        names[0] + "\n",
        "notes.txt",
        None,
        5,
    ):
        assert manager_module._name_time_ms(not_a_backup) is None


def test_one_destination_failing_does_not_stop_the_others(env):
    env.a.fail.add("put")  # the first one, so the others come after the failure
    report = env.manager().backup(env.source)
    assert report.ok and report.verified_copies == 2
    assert [copy.ok for copy in report.copies] == [False, True, True]
    (failure,) = report.failures
    assert failure.destination == "a" and failure.info is None
    assert "write failed" in failure.error and "RuntimeError: the network is down" in failure.error
    assert env.stored("a") == [] and env.stored("b") == env.stored("c") == [report.object_name]
    env.assert_no_litter()


@pytest.mark.parametrize("error", [BackupError("disk full"), OSError(5, "I/O error"), ValueError("bug in a plug-in")])
def test_any_kind_of_destination_error_is_contained(env, error):
    env.b.fail.add("put")
    env.b.error = error
    report = env.manager().backup(env.source)
    assert report.verified_copies == 2 and report.failures[0].destination == "b"
    assert str(error) in report.failures[0].error


def test_a_copy_that_does_not_read_back_is_not_counted(env):
    env.b.corrupt_puts = True  # stores something, but not what it was given
    env.c.fail.add("get")  # stores it, but it cannot be read back
    manager = env.manager(min_copies=1)
    report = manager.backup(env.source)
    assert [copy.ok for copy in report.copies] == [True, False, False] and report.ok
    assert "read-back verification failed" in report.copies[1].error
    assert "signature is not valid" in report.copies[1].error
    assert "read-back verification failed" in report.copies[2].error and "network is down" in report.copies[2].error
    assert env.stored("a") == [report.object_name]
    assert env.stored("b") == [] and env.stored("c") == []  # known-bad copies are not left behind
    assert ("delete", report.object_name) in env.b.calls
    env.assert_no_litter()


def test_a_destination_that_returns_another_valid_archive_is_caught(env, monkeypatch):
    """Reading back *a* valid backup is not enough: it has to be this one."""
    manager = env.manager()
    first = env.backup_at(manager, MONDAY)
    env.a.serve_instead = env.path("b", first)  # whatever is asked for, "a" answers with the first backup
    env.clock.now = MONDAY + HOUR
    report = manager.backup(env.source)
    assert [copy.ok for copy in report.copies] == [False, True, True]
    assert "object name does not match" in report.copies[0].error
    # Even if two archives could share a name, the copy read back must be the archive just written.
    monkeypatch.setattr(manager_module, "archive_object_name", lambda info: "medivote-20261123T000000Z-00000000.mvbak")
    report = manager.backup(env.source)
    assert [copy.ok for copy in report.copies] == [False, True, True]
    assert "a different archive was read back" in report.copies[0].error


def test_too_few_verified_copies_is_a_failure_that_carries_the_report(env):
    env.a.fail.add("put")
    env.c.corrupt_puts = True
    with pytest.raises(BackupFailed, match="only 1 of 2 required") as caught:
        env.manager().backup(env.source)
    report = caught.value.report
    assert isinstance(caught.value, BackupError)
    assert not report.ok and report.verified_copies == 1 and len(report.failures) == 2
    assert "a: write failed" in str(caught.value) and "c: read-back verification failed" in str(caught.value)
    assert env.stored("b") == [report.object_name]  # the one good copy is kept
    assert env.stored("a") == [] and env.stored("c") == []
    env.assert_no_litter()


def test_min_copies(env):
    env.a.fail.add("put")
    env.b.fail.add("put")
    assert env.manager(min_copies=1).backup(env.source).verified_copies == 1
    env.b.fail.clear()
    with pytest.raises(BackupFailed, match="only 2 of 3 required"):
        env.manager(min_copies=3).backup(env.source)
    env.a.fail.clear()
    assert env.manager(min_copies=3).backup(env.source).verified_copies == 3
    assert env.manager(min_copies=50).required_copies == 3  # capped at the number of destinations
    single = env.manager(destinations=[env.a])
    assert single.required_copies == 1 and single.backup(env.source).ok
    env.a.fail.add("put")
    with pytest.raises(BackupFailed, match="only 0 of 1 required"):
        single.backup(env.source)


def test_a_source_that_cannot_be_archived_stores_nothing(env):
    os.symlink(env.source / "config.json", env.source / "link")
    with pytest.raises(BackupError, match="symbolic link"):
        env.manager().backup(env.source)
    assert all(env.stored(name) == [] for name in "abc")
    assert all(destination.calls == [] for destination in env.destinations)
    env.assert_no_litter()


@pytest.mark.parametrize("bad_time", [1.5, -1, True, None, "now", 253_402_300_800_000])
def test_the_clock_must_return_integer_milliseconds(env, bad_time):
    env.clock.now = bad_time
    with pytest.raises(BackupError, match="clock"):
        env.manager().backup(env.source)
    assert all(env.stored(name) == [] for name in "abc")


def test_default_clock_and_default_work_directory(env):
    manager = BackupManager(destinations=env.destinations, key=KEY, signer=SIGNER, trusted_signers=TRUSTED)
    report = manager.backup(env.source)
    assert abs(report.info.created_ms - manager_module.system_clock_ms()) < 60_000
    assert isinstance(manager_module.system_clock_ms(), int)
    manager.restore(env.tmp / "restored")
    assert tree_of(env.tmp / "restored") == tree_of(env.source)
    env.assert_no_litter()  # the fallback temporary directory was used and cleaned


@pytest.mark.parametrize(
    "overrides,match",
    [
        (dict(destinations=[]), "at least one destination"),
        (dict(key=b"short"), "32 bytes"),
        (dict(key="k" * 32), "32 bytes"),
        (dict(signer=SIGNER.public_key), "SigningKey"),
        (dict(trusted_signers=[OTHER_SIGNER.public_key]), "signer's own public key"),
        (dict(trusted_signers=[]), "signer's own public key"),
        (dict(trusted_signers=SIGNER.public_key), "trusted_signers"),
        (dict(trusted_signers=[b"short"]), "trusted_signers"),
        (dict(retention=(7, 7, 4)), "RetentionPolicy"),
        (dict(min_copies=0), "min_copies"),
        (dict(min_copies=True), "min_copies"),
        (dict(min_copies=2.0), "min_copies"),
        (dict(clock=12345), "clock"),
    ],
)
def test_constructor_validation(env, overrides, match):
    with pytest.raises(BackupError, match=match):
        env.manager(**overrides)


def test_destinations_need_distinct_names(env, tmp_path):
    twin = LocalDirectoryDestination("a", tmp_path / "dest-b")
    with pytest.raises(BackupError, match="distinct"):
        env.manager(destinations=[env.a, twin])
    nameless = MemoryDestination("")
    with pytest.raises(BackupError, match="distinct"):
        env.manager(destinations=[env.a, nameless])


@pytest.mark.parametrize("bad", [(-1, 7, 4), (7, -1, 4), (7, 7, -1), (True, 7, 4), (7, 1.5, 4), ("7", 7, 4)])
def test_retention_policy_validation(bad):
    with pytest.raises(BackupError, match="retention"):
        RetentionPolicy(*bad)
    assert RetentionPolicy() == RetentionPolicy(7, 7, 4) and RetentionPolicy(0, 0, 0).keep_last == 0


# -- listing and verification ------------------------------------------------


def test_list_backups_is_the_union_with_the_state_of_every_copy(env):
    manager = env.manager()
    first = env.backup_at(manager, MONDAY)
    second = env.backup_at(manager, MONDAY + HOUR + 250)
    third = env.backup_at(manager, MONDAY + 2 * HOUR)
    env.path("b", first).unlink()  # one copy lost
    flip(env.path("c", first))  # one copy damaged
    env.path("a", second).unlink()
    env.path("b", second).unlink()  # only at c now
    for name in "ab":  # the third is damaged everywhere it remains
        flip(env.path(name, third))
    env.path("c", third).unlink()
    (env.directories["a"] / "notes.txt").write_bytes(b"not a backup")
    (env.directories["a"] / "medivote-latest.mvbak").write_bytes(b"not a backup name")

    records = manager.list_backups()
    assert all(isinstance(record, BackupRecord) for record in records)
    assert [record.object_name for record in records] == [third, second, first]  # newest first
    by_name = {record.object_name: record for record in records}

    assert by_name[first].verified and by_name[first].verified_destinations == ("a",)
    assert [(copy.destination, copy.ok) for copy in by_name[first].copies] == [("a", True), ("c", False)]
    assert "signature is not valid" in by_name[first].copies[1].error
    assert by_name[first].info.created_ms == by_name[first].created_ms == MONDAY

    assert by_name[second].verified_destinations == ("c",) and len(by_name[second].copies) == 1
    assert by_name[second].created_ms == MONDAY + HOUR + 250  # from the signed header, to the millisecond

    assert not by_name[third].verified and by_name[third].info is None
    assert by_name[third].verified_destinations == () and len(by_name[third].copies) == 2
    assert by_name[third].created_ms == MONDAY + 2 * HOUR  # only what the name claims
    env.assert_no_litter()


def test_verify_all(env):
    manager = env.manager()
    first = env.backup_at(manager, MONDAY)
    second = env.backup_at(manager, MONDAY + HOUR)
    statuses = manager.verify_all()
    assert all(isinstance(status, CopyStatus) for status in statuses)
    assert [(s.object_name, s.destination, s.ok) for s in statuses] == [
        (second, "a", True), (second, "b", True), (second, "c", True),
        (first, "a", True), (first, "b", True), (first, "c", True),
    ]
    assert all(status.info is not None and status.error == "" for status in statuses)

    flip(env.path("b", second), position=5)  # in the magic line
    flip(env.path("c", first), position=-1)  # in the signature
    data = env.path("a", first).read_bytes()
    env.path("a", first).write_bytes(data[:-10])  # truncated
    bad = {(s.object_name, s.destination): s.error for s in manager.verify_all() if not s.ok}
    assert set(bad) == {(second, "b"), (first, "c"), (first, "a")}
    assert "not a MediVote backup" in bad[(second, "b")]
    assert "signature is not valid" in bad[(first, "c")]
    assert "truncated" in bad[(first, "a")]
    env.assert_no_litter()


def test_destinations_that_cannot_be_listed(env):
    manager = env.manager()
    name = env.backup_at(manager, MONDAY)
    env.b.fail.add("list")
    statuses = manager.verify_all()
    assert [(s.object_name, s.destination, s.ok) for s in statuses] == [(name, "a", True), (name, "c", True), ("", "b", False)]
    assert "could not list" in statuses[-1].error and "network is down" in statuses[-1].error
    (record,) = manager.list_backups()
    assert record.verified_destinations == ("a", "c")
    env.a.fail.add("list")
    env.c.fail.add("list")
    for operation in (manager.verify_all, manager.list_backups, manager.prune):
        with pytest.raises(BackupError, match="no destination could be listed"):
            operation()
    with pytest.raises(BackupError, match="no backup copy could be verified"):
        manager.restore(env.tmp / "restored")
    assert all(env.stored(n) == [name] for n in "abc") and not (env.tmp / "restored").exists()


def test_a_wrong_key_or_an_untrusted_signer_verifies_nothing_and_deletes_nothing(env):
    names = [env.backup_at(env.manager(), MONDAY + i * DAY) for i in range(3)]
    for stranger in (
        env.manager(key=OTHER_KEY, retention=RetentionPolicy(1, 0, 0)),
        env.manager(signer=OTHER_SIGNER, trusted_signers=[OTHER_SIGNER.public_key], retention=RetentionPolicy(1, 0, 0)),
    ):
        statuses = stranger.verify_all()
        assert len(statuses) == 9 and not any(status.ok for status in statuses)
        assert all("wrong backup key" in s.error or "not trusted" in s.error for s in statuses)
        assert [record.verified for record in stranger.list_backups()] == [False, False, False]
        assert stranger.prune() == []  # it can verify nothing, so it may delete nothing
        with pytest.raises(BackupError, match="no backup copy could be verified"):
            stranger.restore(env.tmp / "restored")
        assert not (env.tmp / "restored").exists()
        assert all(env.stored(name) == names for name in "abc")
    env.assert_no_litter()


def test_an_old_archive_renamed_to_look_new_is_not_believed(env):
    """Storage cannot roll a node back by presenting an old backup under a newer name."""
    manager = env.manager(retention=RetentionPolicy(1, 0, 0))
    old = env.backup_at(manager, MONDAY, generation=1)
    new = env.backup_at(manager, MONDAY + DAY, generation=2)
    forged = "medivote-20270101T000000Z-" + old[-14:]  # same id prefix, a later time
    assert NAME.fullmatch(forged) and forged > new
    for name in "abc":
        shutil.copyfile(env.path(name, old), env.path(name, forged))
    assert verify_archive(env.path("a", forged), key=KEY, trusted_signers=TRUSTED)  # a perfectly valid archive

    statuses = {(s.object_name, s.destination): s for s in manager.verify_all()}
    assert all(not statuses[(forged, name)].ok for name in "abc")
    assert "does not match" in statuses[(forged, "a")].error
    assert not manager.list_backups()[0].verified and manager.list_backups()[0].object_name == forged

    report = manager.restore(env.tmp / "restored")
    assert report.object_name == new and generation(env.tmp / "restored") == "generation 2"
    assert [failure.object_name for failure in report.failures] == [forged] * 3
    with pytest.raises(BackupError, match="does not match"):  # also when asked for by name
        manager.restore(env.tmp / "by-name", archive_name=forged)
    assert not (env.tmp / "by-name").exists()

    assert manager.prune() == [old]  # the real newest is kept; the forgery neither counts nor is touched
    assert all(env.stored(name) == sorted([new, forged]) for name in "abc")


# -- restore -----------------------------------------------------------------


def test_restore_takes_the_newest_backup(env):
    manager = env.manager()
    names = [env.backup_at(manager, MONDAY + i * HOUR, generation=i) for i in (1, 2, 3)]
    expected = tree_of(env.source)
    report = manager.restore(env.tmp / "restored")
    assert isinstance(report, RestoreReport)
    assert report.object_name == names[2] and report.destination == "a" and report.failures == ()
    assert report.dest_dir == env.tmp / "restored" and report.info.created_ms == MONDAY + 3 * HOUR
    assert tree_of(env.tmp / "restored") == expected and generation(env.tmp / "restored") == "generation 3"
    assert sorted(os.listdir(env.tmp)) == sorted(
        ["data", "work", "system-temp", "scratch", "dest-a", "dest-b", "dest-c", "restored"]
    )
    env.assert_no_litter()


def test_restore_a_named_backup(env):
    manager = env.manager()
    names = [env.backup_at(manager, MONDAY + i * HOUR, generation=i) for i in (1, 2, 3)]
    report = manager.restore(env.tmp / "restored", archive_name=names[0])
    assert report.object_name == names[0] and generation(env.tmp / "restored") == "generation 1"
    for bad_name in ("notes.txt", "../" + names[0], names[0] + "x", "", 5):
        with pytest.raises(BackupError, match="not a backup object name"):
            manager.restore(env.tmp / "other", archive_name=bad_name)
    missing = "medivote-20200101T000000Z-00000000.mvbak"
    with pytest.raises(BackupError, match="no backup copy could be verified"):
        manager.restore(env.tmp / "other", archive_name=missing)
    flip(env.path("a", names[1]))
    flip(env.path("b", names[1]))
    env.path("c", names[1]).unlink()
    with pytest.raises(BackupError, match="no backup copy could be verified"):  # a named backup has no fallback
        manager.restore(env.tmp / "other", archive_name=names[1])
    assert not (env.tmp / "other").exists()
    env.assert_no_litter()


def test_restore_falls_back_to_another_destination(env):
    manager = env.manager()
    env.backup_at(manager, MONDAY, generation=1)
    newest = env.backup_at(manager, MONDAY + HOUR, generation=2)
    flip(env.path("a", newest))  # corrupted after it was written and verified
    report = manager.restore(env.tmp / "restored")
    assert report.object_name == newest and report.destination == "b"
    assert [(f.destination, f.object_name, f.ok) for f in report.failures] == [("a", newest, False)]
    assert "signature is not valid" in report.failures[0].error
    assert generation(env.tmp / "restored") == "generation 2"

    data = env.path("b", newest).read_bytes()
    env.path("b", newest).write_bytes(data[: len(data) // 2])  # and the second copy is cut in half
    report = manager.restore(env.tmp / "again")
    assert report.destination == "c" and [f.destination for f in report.failures] == ["a", "b"]
    assert tree_of(env.tmp / "again") == tree_of(env.source)
    env.assert_no_litter()


def test_restore_skips_unreachable_destinations(env):
    manager = env.manager()
    newest = env.backup_at(manager, MONDAY, generation=1)
    env.a.fail.add("list")
    env.b.fail.add("get")
    report = manager.restore(env.tmp / "restored")
    assert report.destination == "c"
    assert [(f.destination, f.object_name) for f in report.failures] == [("a", ""), ("b", newest)]
    env.b.fail.clear()
    env.a.fail = {"get"}
    env.path("b", newest).unlink()  # simply not there any more
    report = manager.restore(env.tmp / "again", archive_name=newest)
    assert report.destination == "c" and [f.destination for f in report.failures] == ["a", "b"]


def test_restore_falls_back_to_an_older_backup_when_no_copy_of_the_newest_verifies(env):
    manager = env.manager()
    older = env.backup_at(manager, MONDAY, generation=1)
    newest = env.backup_at(manager, MONDAY + HOUR, generation=2)
    for name in "abc":
        flip(env.path(name, newest))
    (env.directories["a"] / "medivote-20990101T000000Z-deadbeef.mvbak").write_bytes(b"planted junk")
    report = manager.restore(env.tmp / "restored")
    assert report.object_name == older and generation(env.tmp / "restored") == "generation 1"
    assert [f.object_name for f in report.failures] == ["medivote-20990101T000000Z-deadbeef.mvbak"] + [newest] * 3

    for name in "abc":
        flip(env.path(name, older))
    before = sorted(os.listdir(env.tmp))
    with pytest.raises(BackupError, match="no backup copy could be verified") as caught:
        manager.restore(env.tmp / "nothing")
    assert "signature is not valid" in str(caught.value)
    assert not (env.tmp / "nothing").exists() and sorted(os.listdir(env.tmp)) == before
    env.assert_no_litter()


def test_restore_with_no_backups_at_all(env):
    with pytest.raises(BackupError, match="none found"):
        env.manager().restore(env.tmp / "restored")
    assert not (env.tmp / "restored").exists()


def test_restore_refuses_a_destination_that_is_not_empty(env):
    manager = env.manager()
    env.backup_at(manager, MONDAY)
    for destination in env.destinations:
        destination.calls.clear()
    occupied = env.tmp / "occupied"
    occupied.mkdir()
    (occupied / "precious").write_bytes(b"keep me")
    with pytest.raises(BackupError, match="not empty"):
        manager.restore(occupied)
    assert tree_of(occupied) == {"precious": b"keep me"}
    assert all(destination.calls == [] for destination in env.destinations)  # refused before anything was fetched
    with pytest.raises(BackupError, match="not empty"):
        manager.restore(env.source)
    with pytest.raises(BackupError, match="parent directory"):
        manager.restore(env.tmp / "no" / "such" / "place")
    os.symlink(env.tmp / "elsewhere", env.tmp / "link")
    with pytest.raises(BackupError, match="symbolic link"):
        manager.restore(env.tmp / "link")
    assert not (env.tmp / "elsewhere").exists() and not (env.tmp / "no").exists()
    (occupied / "precious").unlink()
    manager.restore(occupied)  # an existing empty directory is fine
    assert tree_of(occupied) == tree_of(env.source)


def test_post_restore_check_runs_before_anything_is_put_in_place(env):
    manager = env.manager()
    env.backup_at(manager, MONDAY, generation=1)
    target = env.tmp / "restored"
    seen = {}

    def check(path):
        seen["path"] = path
        seen["tree"] = tree_of(path)
        seen["target existed"] = target.exists()
        (path / "index-built-by-the-check").write_bytes(b"ok")  # the check may prepare the directory

    report = manager.restore(target, post_restore_check=check)
    assert isinstance(seen["path"], Path) and seen["path"] != target
    assert seen["path"].parent.parent == env.tmp  # staged next to the destination: same file system
    assert seen["tree"] == tree_of(env.source) and seen["target existed"] is False
    assert not seen["path"].exists()  # the staged directory itself was moved, not copied
    expected = dict(tree_of(env.source), **{"index-built-by-the-check": b"ok"})
    assert tree_of(target) == expected and report.dest_dir == target
    env.assert_no_litter()


@pytest.mark.parametrize("pre_existing", [False, True])
def test_a_failing_post_restore_check_leaves_nothing_behind(env, pre_existing):
    manager = env.manager()
    env.backup_at(manager, MONDAY, generation=1)
    target = env.tmp / "restored"
    if pre_existing:
        target.mkdir()
    before = sorted(os.listdir(env.tmp))
    calls = []

    def check(path):
        calls.append(path)
        raise ValueError("block 7 does not link to block 6")

    with pytest.raises(BackupError, match="post-restore check rejected .*block 7 does not link") as caught:
        manager.restore(target, post_restore_check=check)
    assert isinstance(caught.value.__cause__, ValueError)
    assert len(calls) == 1  # the same content is not tried again from another destination
    assert sorted(os.listdir(env.tmp)) == before  # no staging directory, no archive copy
    if pre_existing:
        assert os.listdir(target) == []
    else:
        assert not target.exists()
    assert not calls[0].exists()
    env.assert_no_litter()

    def interrupted(path):
        raise KeyboardInterrupt()

    with pytest.raises(KeyboardInterrupt):
        manager.restore(target, post_restore_check=interrupted)
    assert sorted(os.listdir(env.tmp)) == before
    manager.restore(target, post_restore_check=lambda path: None)  # and a passing check restores
    assert tree_of(target) == tree_of(env.source)


def test_a_failure_at_the_final_rename_leaves_nothing_behind(env, monkeypatch):
    manager = env.manager()
    env.backup_at(manager, MONDAY)
    before = sorted(os.listdir(env.tmp))

    def crowd_in(path):  # something else creates the destination while the check is running
        (env.tmp / "restored").mkdir()
        (env.tmp / "restored" / "squatter").write_bytes(b"mine")

    with pytest.raises(BackupError, match="not empty"):
        manager.restore(env.tmp / "restored", post_restore_check=crowd_in)
    assert tree_of(env.tmp / "restored") == {"squatter": b"mine"}
    assert sorted(os.listdir(env.tmp)) == sorted(before + ["restored"])


# -- retention ---------------------------------------------------------------


def test_select_kept_buckets():
    sunday_last_ms = ("sun", MONDAY + 7 * DAY - 1)
    monday_first_ms = ("mon", MONDAY + 7 * DAY)
    assert select_kept([sunday_last_ms, monday_first_ms], RetentionPolicy(1, 0, 0)) == {"mon"}
    assert select_kept([sunday_last_ms, monday_first_ms], RetentionPolicy(1, 0, 2)) == {"mon", "sun"}  # two weeks
    assert select_kept([sunday_last_ms, monday_first_ms], RetentionPolicy(1, 2, 0)) == {"mon", "sun"}  # two days
    same_day = [("early", MONDAY + HOUR), ("late", MONDAY + 23 * HOUR)]
    assert select_kept(same_day, RetentionPolicy(1, 5, 5)) == {"late"}  # one per day: the newest
    assert select_kept(same_day, RetentionPolicy(2, 0, 0)) == {"early", "late"}
    week = [(f"d{i}", MONDAY + i * DAY) for i in range(7)]  # Monday .. Sunday of one week
    assert select_kept(week, RetentionPolicy(1, 0, 4)) == {"d6"}
    assert select_kept(week, RetentionPolicy(1, 3, 0)) == {"d6", "d5", "d4"}
    assert select_kept(week + [("next", MONDAY + 7 * DAY)], RetentionPolicy(1, 0, 4)) == {"next", "d6"}
    # keep_last below one is treated as one; an empty list keeps nothing; order of input does not matter
    assert select_kept(week, RetentionPolicy(0, 0, 0)) == {"d6"}
    assert select_kept(list(reversed(week)), RetentionPolicy(0, 0, 0)) == {"d6"}
    assert select_kept([], RetentionPolicy()) == set()
    assert select_kept([("a", 5), ("b", 5)], RetentionPolicy(1, 0, 0)) == {"b"}  # a tie is broken by name
    # buckets are days and weeks that HAVE backups: a long gap does not use them up
    sparse = [("old", MONDAY - 300 * DAY), ("mid", MONDAY - 100 * DAY), ("new", MONDAY)]
    assert select_kept(sparse, RetentionPolicy(1, 3, 0)) == {"old", "mid", "new"}
    # 1970-01-01 was a Thursday: Sunday the 4th and Monday the 5th are in different weeks
    assert select_kept([("sun", 3 * DAY), ("mon", 4 * DAY)], RetentionPolicy(1, 0, 2)) == {"sun", "mon"}
    assert select_kept([("thu", 0), ("sun", 3 * DAY)], RetentionPolicy(1, 0, 2)) == {"sun"}


SCHEDULE = [  # (day offset from a Monday, hour)
    (0, 10),   # 0  week 0, Monday
    (2, 10),   # 1  week 0, Wednesday
    (6, 23),   # 2  week 0, Sunday night      <- newest of week 0
    (7, 1),    # 3  week 1, Monday morning
    (11, 8),   # 4  week 1, Friday
    (11, 20),  # 5  week 1, Friday evening    <- newest of its day and of week 1
    (15, 8),   # 6  week 2, Tuesday           <- newest of its day
    (16, 8),   # 7  week 2, Wednesday
    (16, 12),  # 8  week 2, Wednesday         <- second newest overall
    (16, 18),  # 9  week 2, Wednesday         <- newest overall
]


def test_retention_with_an_injected_clock(env):
    manager = env.manager(retention=RetentionPolicy(keep_last=2, keep_daily=3, keep_weekly=3))
    names = [env.backup_at(manager, MONDAY + day * DAY + hour * HOUR) for day, hour in SCHEDULE]
    assert names == sorted(names)
    kept = [names[i] for i in (2, 5, 6, 8, 9)]
    expired = [names[i] for i in (0, 1, 3, 4, 7)]
    env.clock.now = MONDAY + 400 * DAY  # pruning long afterwards changes nothing: buckets, not the calendar
    assert manager.prune() == expired  # oldest first
    assert all(env.stored(name) == kept for name in "abc")
    assert manager.prune() == []
    assert [record.object_name for record in manager.list_backups()] == kept[::-1]
    assert manager.restore(env.tmp / "restored").object_name == names[9]
    env.assert_no_litter()


def test_default_retention_keeps_a_week_of_backups(env):
    manager = env.manager()
    names = [env.backup_at(manager, MONDAY + i * HOUR) for i in range(9)]
    assert manager.prune() == names[:2]  # keep_last = 7
    assert env.stored("a") == names[2:]


def test_prune_always_keeps_the_newest_verified_backup(env):
    manager = env.manager(retention=RetentionPolicy(keep_last=0, keep_daily=0, keep_weekly=0))
    names = [env.backup_at(manager, MONDAY + i * DAY) for i in range(4)]
    assert manager.prune() == names[:3]
    assert all(env.stored(name) == [names[3]] for name in "abc")
    assert manager.prune() == []
    assert manager.restore(env.tmp / "restored").object_name == names[3]

    newer = env.backup_at(manager, MONDAY + 10 * DAY)
    for name in "abc":
        flip(env.path(name, newer))  # the newest by name no longer verifies anywhere
    assert manager.prune() == []  # so the newest VERIFIED one is still the one to keep
    assert all(env.stored(name) == [names[3], newer] for name in "abc")


def test_prune_counts_only_verified_backups(env):
    manager = env.manager(retention=RetentionPolicy(keep_last=2, keep_daily=0, keep_weekly=0))
    names = [env.backup_at(manager, MONDAY + i * DAY) for i in range(4)]
    for name in "abc":
        flip(env.path(name, names[3]))  # damaged everywhere: must not take one of the two places
    flip(env.path("a", names[2]))  # damaged in one place only: still a verified backup
    assert manager.prune() == [names[0]]
    assert env.stored("a") == env.stored("b") == env.stored("c") == names[1:]  # nothing unverifiable was deleted
    (env.directories["a"] / "unrelated.txt").write_bytes(b"x")
    (env.directories["a"] / "medivote-20990101T000000Z-deadbeef.mvbak").write_bytes(b"junk with a backup name")
    assert manager.prune() == []
    assert len(env.stored("a")) == 5


def test_prune_removes_every_copy_of_an_expired_backup_even_damaged_ones(env):
    manager = env.manager(retention=RetentionPolicy(keep_last=1, keep_daily=0, keep_weekly=0))
    names = [env.backup_at(manager, MONDAY + i * DAY) for i in range(2)]
    flip(env.path("a", names[0]))  # expired, verified at b and c; the copy at a is damaged
    env.path("c", names[0]).unlink()
    assert manager.prune() == [names[0]]
    assert all(env.stored(name) == [names[1]] for name in "abc")


def test_prune_reports_deletions_that_failed(env):
    manager = env.manager(retention=RetentionPolicy(keep_last=1, keep_daily=0, keep_weekly=0))
    names = [env.backup_at(manager, MONDAY + i * DAY) for i in range(3)]
    env.b.fail.add("delete")
    with pytest.raises(PruneFailed, match="could not delete") as caught:
        manager.prune()
    assert isinstance(caught.value, BackupError)
    assert caught.value.deleted == []  # nothing is completely gone yet
    assert [(f.destination, f.object_name) for f in caught.value.failures] == [("b", names[0]), ("b", names[1])]
    assert "delete failed" in caught.value.failures[0].error
    assert env.stored("a") == env.stored("c") == [names[2]]  # the other destinations were still pruned
    assert env.stored("b") == names
    env.b.fail.clear()
    assert manager.prune() == names[:2]  # the next run finishes the job
    assert env.stored("b") == [names[2]]


def test_prune_with_an_unreachable_destination(env):
    manager = env.manager(retention=RetentionPolicy(keep_last=1, keep_daily=0, keep_weekly=0))
    names = [env.backup_at(manager, MONDAY + i * DAY) for i in range(3)]
    env.c.fail.add("list")
    assert manager.prune() == names[:2]
    assert env.stored("a") == env.stored("b") == [names[2]] and env.stored("c") == names
    env.c.fail.clear()
    env.path("a", names[2]).unlink()
    env.path("b", names[2]).unlink()  # the newest now survives only at c
    assert manager.prune() == names[:2] and env.stored("c") == [names[2]]


def test_prune_with_nothing_to_do(env):
    assert env.manager().prune() == []
    assert env.manager().list_backups() == [] and env.manager().verify_all() == []


# -- other destinations, and the whole story ---------------------------------


def test_any_object_implementing_the_protocol_works(env):
    memory = [MemoryDestination("m1"), MemoryDestination("m2")]
    manager = env.manager(destinations=memory + [env.a])
    name = manager.backup(env.source).object_name
    assert memory[0].objects[name] == memory[1].objects[name] == env.path("a", name).read_bytes()
    damaged = bytearray(memory[0].objects[name])
    damaged[100] ^= 1
    memory[0].objects[name] = bytes(damaged)
    report = manager.restore(env.tmp / "restored")
    assert report.destination == "m2" and tree_of(env.tmp / "restored") == tree_of(env.source)
    memory[1].objects["medivote-not-ours"] = b"ignored"
    memory[1].objects[5] = b"a destination may even return nonsense names"  # type: ignore[index]
    memory[1].objects[("a", "b")] = b"of any type"  # type: ignore[index]
    (record,) = manager.list_backups()
    assert record.object_name == name and record.verified_destinations == ("m2", "a")
    assert [(copy.destination, copy.ok) for copy in record.copies] == [("m1", False), ("m2", True), ("a", True)]
    assert manager.restore(env.tmp / "again").destination == "m2"


def test_disaster_recovery_with_a_split_key(env):
    """Back up, lose the node and the key, rebuild the key from shares held by three people, restore."""
    shares = split_secret(KEY, 3, 5)
    manager = env.manager()
    env.backup_at(manager, MONDAY, generation=1)
    env.backup_at(manager, MONDAY + DAY, generation=2)
    expected = tree_of(env.source)
    shutil.rmtree(env.source)
    shutil.rmtree(env.directories["a"])  # and one of the backup disks is gone too
    recovered_key = recover_secret([shares[4], shares[0], shares[2]])
    with pytest.raises(BackupError):
        recover_secret(shares[:2])
    rebuilt = BackupManager(
        destinations=env.destinations,
        key=recovered_key,
        signer=OTHER_SIGNER,  # a new operator key on the new machine ...
        trusted_signers=[OTHER_SIGNER.public_key, SIGNER.public_key],  # ... that still trusts the old one
        work_dir=env.work,
    )
    report = rebuilt.restore(env.source)
    assert report.destination == "b" and tree_of(env.source) == expected
    assert [(f.destination, f.object_name) for f in report.failures] == [("a", "")]
    env.assert_no_litter()
