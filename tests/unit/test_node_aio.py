"""The node's time limit and its bounded stop, and that a lost cancellation cannot hang a node.

Background: on Python 3.11 ``asyncio.wait_for`` can hand back a result and drop the cancellation
of its caller.  The node's send loop was built on it, so on 3.11 a node could fail to stop.  See
``medivote/node/aio.py``.
"""
import ast
import asyncio
import pathlib
import time

import pytest

import medivote
from medivote.node import aio
from medivote.node import p2p as p2p_module
from medivote.node.aio import stop_tasks, within

from .test_node_support import Cluster, wait_for


def run(coro):
    return asyncio.run(coro)


# -- within ------------------------------------------------------------------------------------


def test_within_returns_what_the_call_returns_and_passes_on_what_it_raises():
    async def scenario():
        async def answer():
            await asyncio.sleep(0)
            return 7

        async def broken():
            await asyncio.sleep(0)
            raise ValueError("no")

        assert await within(1.0, answer()) == 7
        assert await within(None, answer()) == 7
        with pytest.raises(ValueError):
            await within(1.0, broken())
        future = asyncio.get_running_loop().create_future()
        asyncio.get_running_loop().call_soon(future.set_result, "set")
        assert await within(1.0, future) == "set"

    run(scenario())


def test_within_raises_timeout_and_what_was_awaited_has_ended():
    async def scenario():
        state = []

        async def slow():
            try:
                await asyncio.sleep(3600)
            except asyncio.CancelledError:
                state.append("cancelled")
                raise

        started = time.monotonic()
        with pytest.raises(asyncio.TimeoutError):
            await within(0.05, slow())
        assert state == ["cancelled"]
        assert time.monotonic() - started < 2
        future = asyncio.get_running_loop().create_future()
        with pytest.raises(TimeoutError):
            await within(0.01, future)
        assert future.cancelled()
        task = asyncio.current_task()
        assert task is not None and task.cancelling() == 0  # the time-out left no cancellation behind

    run(scenario())


def test_the_awaited_call_runs_in_the_calling_task():
    """So a cancellation of the caller arrives in the call itself, on every Python version."""

    async def scenario():
        async def who():
            await asyncio.sleep(0)
            return asyncio.current_task()

        assert await within(1.0, who()) is asyncio.current_task()

    run(scenario())


def test_a_cancellation_that_arrives_as_the_call_finishes_is_not_lost():
    """The fault of 3.11's ``wait_for``, as a loop like the node's send loop meets it."""

    async def scenario():
        rounds = 0
        loop_task = None

        async def send():
            nonlocal rounds
            rounds += 1
            await asyncio.sleep(0)
            loop_task.cancel()  # the request to stop lands in the very step in which the send ends

        async def send_loop():
            while True:
                await within(5.0, send())
                await asyncio.sleep(0)

        loop_task = asyncio.ensure_future(send_loop())
        _, pending = await asyncio.wait({loop_task}, timeout=2.0)
        try:
            assert not pending, "the loop went on after it was cancelled"
            assert loop_task.cancelled()
            assert rounds == 1
        finally:
            await stop_tasks([loop_task], patience=1.0)

    run(scenario())


def test_a_cancellation_and_a_time_out_that_fall_together_end_as_a_cancellation():
    async def scenario():
        async def body():
            await within(0.05, asyncio.sleep(3600))

        task = asyncio.ensure_future(body())
        await asyncio.sleep(0.01)
        asyncio.get_running_loop().call_later(0.04, task.cancel)
        _, pending = await asyncio.wait({task}, timeout=2.0)
        assert not pending
        assert task.cancelled() or isinstance(task.exception(), TimeoutError)

        # Cancelled first, timed out while it was still ending: it is a cancellation.
        async def lingering():
            try:
                await asyncio.sleep(3600)
            finally:
                await asyncio.sleep(0.1)  # still unwinding when the time is up

        async def outer():
            await within(0.05, lingering())

        task = asyncio.ensure_future(outer())
        await asyncio.sleep(0.01)
        task.cancel()
        _, pending = await asyncio.wait({task}, timeout=2.0)
        assert not pending and task.cancelled()

    run(scenario())


def test_the_package_does_not_call_asyncio_wait_for():
    """``within`` exists because ``asyncio.wait_for`` loses cancellations on 3.11: keep it out."""
    root = pathlib.Path(medivote.__file__).parent
    found = []
    for path in sorted(root.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "wait_for":
                found.append(f"{path.relative_to(root)}:{node.lineno}")
            if isinstance(node, ast.ImportFrom) and node.module == "asyncio":
                if any(alias.name == "wait_for" for alias in node.names):
                    found.append(f"{path.relative_to(root)}:{node.lineno}")
    assert found == []


# -- stop_tasks --------------------------------------------------------------------------------


def test_stop_tasks_cancels_and_waits_and_takes_any_mix_of_tasks():
    async def scenario():
        async def idle():
            await asyncio.sleep(3600)

        async def finished():
            return None

        async def failed():
            raise RuntimeError("an old failure")

        tasks = [asyncio.ensure_future(idle()) for _ in range(5)]
        over = asyncio.ensure_future(finished())
        bad = asyncio.ensure_future(failed())
        await asyncio.sleep(0.01)
        assert await stop_tasks([*tasks, over, bad]) == []
        assert all(task.cancelled() for task in tasks)
        assert over.done() and not over.cancelled()
        assert isinstance(bad.exception(), RuntimeError)  # not raised by stop_tasks
        assert await stop_tasks([]) == []
        assert await stop_tasks(tasks) == []  # again, on tasks that have ended

    run(scenario())


def test_a_task_that_lost_one_cancellation_is_cancelled_again():
    async def scenario():
        heard = []

        async def deaf_once():
            try:
                await asyncio.sleep(3600)
            except asyncio.CancelledError:
                heard.append("first")  # dropped, as 3.11's wait_for could drop it
            await asyncio.sleep(3600)

        task = asyncio.ensure_future(deaf_once())
        await asyncio.sleep(0.01)
        started = time.monotonic()
        assert await stop_tasks([task], recancel=0.05, patience=5.0) == []
        assert time.monotonic() - started < 2
        assert heard == ["first"] and task.cancelled()

    run(scenario())


def test_a_task_that_never_ends_is_reported_and_left_after_a_bounded_time(caplog):
    async def scenario():
        release = asyncio.Event()

        async def stubborn():
            while not release.is_set():
                try:
                    await asyncio.sleep(3600)
                except asyncio.CancelledError:
                    pass

        async def idle():
            await asyncio.sleep(3600)

        bad, good = asyncio.ensure_future(stubborn()), asyncio.ensure_future(idle())
        await asyncio.sleep(0.01)
        started = time.monotonic()
        left = await stop_tasks([bad, good], what="test task", recancel=0.02, patience=0.2)
        assert 0.15 < time.monotonic() - started < 2
        assert left == [bad] and good.cancelled() and not bad.done()
        release.set()
        assert await stop_tasks([bad], recancel=0.02, patience=2.0) == []

    with caplog.at_level("ERROR", logger=aio.__name__):
        run(scenario())
    assert any("did not end" in record.getMessage() and "test task" in record.getMessage() for record in caplog.records)


def test_stop_tasks_leaves_out_the_task_that_calls_it():
    async def scenario():
        group = []

        async def idle():
            await asyncio.sleep(3600)

        async def member():
            await asyncio.sleep(0.01)
            assert await stop_tasks(group) == []
            return "ended in my own time"

        other = asyncio.ensure_future(idle())
        me = asyncio.ensure_future(member())
        group.extend([other, me])
        assert await within(2.0, me) == "ended in my own time"
        assert other.cancelled()

    run(scenario())


def test_stop_tasks_can_itself_be_cancelled():
    async def scenario():
        async def stubborn():
            while True:
                try:
                    await asyncio.sleep(3600)
                except asyncio.CancelledError:
                    if stop.is_set():
                        raise

        stop = asyncio.Event()
        bad = asyncio.ensure_future(stubborn())
        await asyncio.sleep(0.01)
        stopper = asyncio.ensure_future(stop_tasks([bad], recancel=0.02, patience=60.0))
        await asyncio.sleep(0.1)
        stopper.cancel()
        _, pending = await asyncio.wait({stopper}, timeout=2.0)
        assert not pending and stopper.cancelled()
        stop.set()
        assert await stop_tasks([bad], recancel=0.02, patience=2.0) == []

    run(scenario())


# -- the node ----------------------------------------------------------------------------------


def test_a_node_stops_although_one_of_its_peer_tasks_lost_a_cancellation(tmp_path):
    async def scenario():
        cluster = Cluster(tmp_path)
        heard = []

        async def deaf_once():
            try:
                await asyncio.sleep(3600)
            except asyncio.CancelledError:
                heard.append("first")
            await asyncio.sleep(3600)

        try:
            for i in range(2):
                await cluster.start(i)
            node = cluster.nodes[0]
            await wait_for(lambda: len(node.p2p.peers) == 1, what="the two nodes to connect")
            peer = next(iter(node.p2p._peers.values()))
            extra = asyncio.ensure_future(deaf_once())
            peer.tasks.append(extra)
            await asyncio.sleep(0.01)
            started = time.monotonic()
            await cluster.stop(0)
            assert time.monotonic() - started < 3
            assert heard == ["first"] and extra.cancelled()
        finally:
            await cluster.stop_all()

    run(within(60.0, scenario()))  # a stop that hangs fails this test instead of hanging the run


def test_four_nodes_stop_under_a_time_limit_that_drops_cancellations(tmp_path, monkeypatch):
    """Put the 3.11 fault back under the peer loops: they end all the same, and every node stops."""

    async def lossy(seconds, awaitable):
        inner = asyncio.ensure_future(awaitable)
        try:
            done, _ = await asyncio.wait({inner}, timeout=seconds)
        except asyncio.CancelledError:
            if inner.done():
                dropped.append(1)
                return inner.result()  # the fault: the caller's cancellation is gone
            inner.cancel()
            await asyncio.wait({inner})
            raise
        if not done:
            inner.cancel()
            await asyncio.wait({inner})
            raise asyncio.TimeoutError
        return inner.result()

    dropped = []
    monkeypatch.setattr(p2p_module, "within", lossy)

    async def scenario():
        for attempt in range(3):
            cluster = Cluster(tmp_path / f"attempt-{attempt}")
            try:
                for i in range(4):
                    await cluster.start(i)
                nodes = list(cluster.nodes.values())
                await wait_for(lambda: all(n.height >= 3 for n in nodes), what="three blocks on every node")
            finally:
                started = time.monotonic()
                await cluster.stop_all()
                assert time.monotonic() - started < 10
            leftover = [t for t in asyncio.all_tasks() if t is not asyncio.current_task() and not t.done()]
            assert leftover == []

    run(within(120.0, scenario()))
    # How often the fault was met is left to chance (it was, in every run tried); the test does
    # not depend on it.
