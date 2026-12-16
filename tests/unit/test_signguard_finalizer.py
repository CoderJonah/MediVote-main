"""A sign guard that is garbage collected must never freeze the process.

The table of guard locks is protected by a mutex, and a guard that was never
closed gives its lock back from a finalizer.  The garbage collector can run
that finalizer at any moment, including while the same thread is already
inside the table's critical section.  These tests force exactly that and
check that nothing blocks, nothing is released twice and nothing is left
locked.
"""

from __future__ import annotations

import gc
import os
import threading

import pytest

from medivote.chain.commit import PREVOTE
from medivote.chain.consensus import signguard as sg
from medivote.chain.consensus.signguard import SignGuard

DIGEST = bytes(range(32))


def _run(scenario, seconds: float = 20.0) -> None:
    """Run ``scenario`` on its own thread; a thread still alive afterwards is a deadlock."""
    failure: list[BaseException] = []

    def target() -> None:
        try:
            scenario()
        except BaseException as exc:  # reported on the test's thread below
            failure.append(exc)

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(seconds)
    assert not thread.is_alive(), "the thread blocked on the guard lock table"
    if failure:
        raise failure[0]


def _abandon(path) -> None:
    """Open a guard on ``path`` and leave it in a reference cycle without closing it."""
    guard = SignGuard(path)
    guard.myself = guard  # type: ignore[attr-defined]


@pytest.fixture(autouse=True)
def no_automatic_collection():
    gc.collect()
    was_enabled = gc.isenabled()
    gc.disable()  # the tests decide when the collector runs
    try:
        yield
    finally:
        if was_enabled:
            gc.enable()
        gc.collect()


def test_a_guard_collected_while_another_is_being_opened_does_not_block(tmp_path, monkeypatch):
    before = dict(sg._LOCKS)
    original = sg._Lock.__init__

    def collecting_init(self, fd, key):
        gc.collect()  # inside the critical section of _acquire
        original(self, fd, key)

    def scenario() -> None:
        _abandon(tmp_path / "abandoned.json")
        monkeypatch.setattr(sg._Lock, "__init__", collecting_init)
        guard = SignGuard(tmp_path / "wanted.json")
        monkeypatch.setattr(sg._Lock, "__init__", original)
        assert guard.authorize(1, 0, PREVOTE, DIGEST)
        guard.close()

    _run(scenario)
    assert sg._LOCKS == before  # both locks were given back, the abandoned one included
    assert not sg._DEFERRED
    assert not sg._INSIDE
    # the abandoned guard's file is free again for this process and for another one
    reopened = SignGuard(tmp_path / "abandoned.json")
    reopened.close()


def test_a_guard_collected_while_another_is_being_closed_does_not_block(tmp_path, monkeypatch):
    before = dict(sg._LOCKS)
    original = sg._drop
    calls = []

    def collecting_drop(lock):
        calls.append(lock)
        if len(calls) == 1:
            gc.collect()  # inside the critical section of _release
        original(lock)

    def scenario() -> None:
        guard = SignGuard(tmp_path / "wanted.json")
        _abandon(tmp_path / "abandoned.json")
        monkeypatch.setattr(sg, "_drop", collecting_drop)
        guard.close()

    _run(scenario)
    assert len(calls) == 2  # the guard that was closed, then the one the collector found
    assert sg._LOCKS == before
    assert not sg._DEFERRED
    assert not sg._INSIDE


def test_an_abandoned_guard_on_the_same_file_does_not_take_the_lock_away(tmp_path, monkeypatch):
    path = tmp_path / "shared.json"
    original = sg._Lock.__init__
    seen = []

    def scenario() -> None:
        first = SignGuard(path)
        assert first.authorize(1, 0, PREVOTE, DIGEST)
        _abandon(path)  # a second guard on the same file, sharing the lock, never closed
        lock = first._lock
        assert lock is not None and lock.refs == 2

        def collecting_init(self, fd, key):
            gc.collect()
            original(self, fd, key)

        monkeypatch.setattr(sg._Lock, "__init__", collecting_init)
        other = SignGuard(tmp_path / "other.json")  # the collector runs inside this
        monkeypatch.setattr(sg._Lock, "__init__", original)
        seen.append(lock.refs)
        os.fstat(lock.fd)  # still open: the abandoned guard gave up its reference only
        assert first.authorize(2, 0, PREVOTE, DIGEST)
        other.close()
        first.close()

    before = dict(sg._LOCKS)
    _run(scenario)
    assert seen == [1]
    assert sg._LOCKS == before
    assert not sg._DEFERRED


def test_release_from_inside_the_section_is_deferred_not_nested(tmp_path):
    guard = SignGuard(tmp_path / "guard.json")
    lock = guard._lock
    assert lock is not None

    def scenario() -> None:
        with sg._Table():
            sg._release(lock)  # what a finalizer does when it runs inside the section
            assert lock.refs == 1  # nothing happened yet
            assert list(sg._DEFERRED) == [lock]
        assert lock.refs == 0  # dropped as the section ended
        assert not sg._DEFERRED

    _run(scenario)
    guard._lock = None  # its one reference was given up above
    guard.close()
    assert lock.key not in sg._LOCKS


def test_many_threads_opening_and_abandoning_guards_never_block(tmp_path):
    gc.enable()
    errors: list[BaseException] = []

    def worker(number: int) -> None:
        try:
            for turn in range(150):
                _abandon(tmp_path / f"abandoned-{number}-{turn % 5}.json")
                guard = SignGuard(tmp_path / f"own-{number}.json")
                guard.close()
                if turn % 10 == 0:
                    gc.collect()
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(number,), daemon=True) for number in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert not any(thread.is_alive() for thread in threads), "a thread blocked on the guard lock table"
    assert not errors, errors
    gc.collect()
    sg._settle()
    assert not sg._DEFERRED
