"""Two helpers for the node's asyncio code: a time limit, and a stop that cannot wait for ever.

Why the node does not call ``asyncio.wait_for``
-----------------------------------------------

On Python 3.11 ``asyncio.wait_for(coro, t)`` runs ``coro`` in a task of its own.  If the calling
task is cancelled in the very turn of the loop in which that inner task has finished, 3.11 hands
back the result and the cancellation is lost.  A loop written as::

    while True:
        frame = await queue.get()
        await asyncio.wait_for(channel.send(frame), timeout)

then goes round again after ``cancel()`` and waits for the next frame as if nobody had asked it
to stop.  Whoever awaits that task waits for ever.  This is what froze a node's shutdown on 3.11:
the send to a local peer finishes at once, so the window is hit often.  Python 3.12 rewrote
``wait_for`` on top of ``asyncio.timeout`` and lost the fault.

``within`` is that rewrite for every version this package runs on.  ``asyncio.timeout`` (new in
3.11) runs the awaited code in the calling task, so a cancellation always arrives where it was
aimed, and a time-out and a cancellation that fall together are told apart by counting.

``stop_tasks`` is the second line of defence, for a fault of this kind that nobody has found yet:
it cancels again what did not stop, and gives up after a bounded time instead of hanging.

Why a listener is not simply closed
-----------------------------------

``asyncio`` accepts a connection in one turn of the loop and builds its transport in the next.
A ``Server.close()`` between the two makes the transport fail half-built (the server refuses a
connection once it is closed), nobody ever closes its socket, and when the object is collected
Python 3.13 prints "Exception ignored in ... __del__" with a traceback into the log of a node
that stopped cleanly.  It happens whenever a client connects in the moment of the stop.
``stop_accepting`` therefore takes the listening sockets off the loop first; one turn later every
connection that was accepted has its transport, and ``Server.close()`` is safe.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any, Awaitable, Iterable, Optional, TypeVar

__all__ = ["RECANCEL_S", "STOP_PATIENCE_S", "stop_accepting", "stop_tasks", "within"]

_LOG = logging.getLogger(__name__)

T = TypeVar("T")

#: How long ``stop_tasks`` waits for cancelled tasks before it cancels them again.
RECANCEL_S = 0.5
#: How long ``stop_tasks`` goes on before it leaves behind a task that will not end.
STOP_PATIENCE_S = 5.0


async def within(seconds: Optional[float], awaitable: Awaitable[T]) -> T:
    """Await ``awaitable`` for at most ``seconds`` (``None``: no limit).

    Raises ``TimeoutError`` (the same class as ``asyncio.TimeoutError``) when the time is up; what
    was being awaited has then been cancelled and has ended.  A cancellation of the caller is
    never turned into a result or into a time-out.
    """
    async with asyncio.timeout(seconds):
        return await awaitable


def stop_accepting(server: "asyncio.base_events.Server") -> None:
    """Take no more connections on ``server``, without closing it yet.  Waits for nothing.

    Call it, give the loop one turn (``await asyncio.sleep(0)``), then call ``server.close()``:
    see the module documentation.  On a loop that cannot do this (not a selector loop) nothing
    happens here and ``close()`` does all of it, as before.
    """
    loop = asyncio.get_running_loop()
    for sock in server.sockets or ():
        try:
            loop.remove_reader(sock.fileno())
        except (NotImplementedError, OSError, ValueError, RuntimeError):
            pass


async def stop_tasks(
    tasks: Iterable["asyncio.Task[Any]"],
    *,
    what: str = "background task",
    patience: float = STOP_PATIENCE_S,
    recancel: float = RECANCEL_S,
) -> list["asyncio.Task[Any]"]:
    """Cancel ``tasks`` and wait until they have ended.  Never waits longer than ``patience``.

    The calling task is left out, so a task may stop the group it belongs to.  A task that is
    still running ``recancel`` seconds after it was cancelled is cancelled again: one lost
    cancellation must not keep a node from stopping.  A task that outlasts ``patience`` is
    reported in the log and returned; the caller goes on shutting down without it.

    What a task raised is not raised here.  The tasks of the node report their own failures when
    they end (see ``P2P._background_done``); here the exception is only marked as seen, so the
    loop does not log it a second time as "never retrieved".
    """
    loop = asyncio.get_running_loop()
    current = asyncio.current_task()
    mine = [task for task in tasks if task is not current]
    pending = {task for task in mine if not task.done()}
    deadline = loop.time() + max(0.0, patience)
    while pending:
        for task in pending:
            task.cancel()
        left = deadline - loop.time()
        if left <= 0:
            break
        _, pending = await asyncio.wait(pending, timeout=min(max(recancel, 0.01), left))
    for task in mine:
        if task.done() and not task.cancelled():
            task.exception()  # marks it retrieved
    if pending:
        _LOG.error("%d %s(s) did not end %.1f s after being cancelled; going on without", len(pending), what, patience)
    return list(pending)
