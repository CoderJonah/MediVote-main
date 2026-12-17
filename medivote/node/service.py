"""``Node``: one ``ChainDriver`` on asyncio, with its timers, peers and clients.

The driver is a deterministic state machine.  This module is what calls it:

* a ``Broadcast`` action goes to the gossip layer;
* a ``ScheduleTimeout`` action becomes an event-loop timer that calls
  ``driver.on_timeout``;
* a ``Decide`` action (the block is already stored and applied) is announced
  to the peers as the new height.

Every call into the driver happens on the event loop, one at a time, so the
driver needs no locks.  Storing a block (which waits for the disk) therefore
blocks the loop for that long; that is a deliberate simplification.

If the driver halts (a decided block could not be stored or applied) the node
stops: ``run`` closes everything and raises ``ChainError``.  Start it again
over the same data directory; the store is the source of truth.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Callable, Optional, Union

import os

from ..chain.app import ChainApp
from ..chain.consensus import Action, Broadcast, Decide, ScheduleTimeout, Timeout
from ..chain.driver import NEW_HEIGHT, ChainDriver
from ..chain.genesis import fsync_directory
from ..chain.mempool import Mempool
from ..chain.store import BlockStore
from ..chain.tx import Tx
from ..errors import ChainError, MediVoteError
from .layout import DataDir, open_data_dir
from .p2p import P2P
from .rpc import Handler, RpcServer

MAX_TIMERS = 10_000

_LOG = logging.getLogger(__name__)

PathLike = Union[str, "os.PathLike[str]"]
InstallHandlers = Callable[[ChainApp], None]
InstallRoutes = Callable[["Node"], None]


def system_clock_ms() -> int:
    return time.time_ns() // 1_000_000


class Node:
    """One node over one data directory.  Build it, ``await start()``, later ``await stop()``; or ``await run()``."""

    def __init__(
        self,
        data_dir: PathLike,
        *,
        password: str,
        install_handlers: InstallHandlers,
        clock_ms: Callable[[], int] = system_clock_ms,
        static_dir: Optional[PathLike] = None,
    ) -> None:
        """Open the data directory, restore the state and build the driver.  Opens no sockets yet.

        ``static_dir``, if given, is the directory the HTTP server hands the
        voting page out from, instead of the configuration's ``rpc.static_dir``.

        The key in ``keys/validator.json`` is the node's identity towards its
        peers.  The node takes part in consensus if that key is one of the
        genesis validators and only follows the chain otherwise.
        """
        if not callable(install_handlers):
            raise ChainError("install_handlers must be callable")
        self.layout: DataDir = open_data_dir(data_dir)
        self.genesis = self.layout.load_genesis()
        self.config = self.layout.load_config()
        self._key = self.layout.load_key(password)
        limits, timeouts = self.config.limits, self.config.timeouts
        self._store = BlockStore(self.layout.blocks_dir, self.genesis)
        try:
            app = ChainApp(self.genesis)
            install_handlers(app)
            self.is_validator = self._key.public_key in self.genesis.validators
            self.driver = ChainDriver(
                genesis=self.genesis,
                store=self._store,
                app=app,
                key=self._key if self.is_validator else None,
                guard_dir=self.layout.guard_dir,
                mempool=Mempool(max_txs=limits.mempool_txs, max_bytes=limits.mempool_bytes),
                clock_ms=clock_ms,
                timeouts=timeouts.consensus(),
                snapshot_dir=self.layout.snapshots_dir,
                snapshot_every=limits.snapshot_every,
                snapshots_kept=limits.snapshots_kept,
                # Validating what clients and peers submit happens on the loop consensus runs on:
                # at most one block's worth of it between two blocks, unless the operator says otherwise.
                check_budget=limits.tx_check_budget or self.genesis.params.block_cost_limit,
            )
            self._timers: dict[Timeout, asyncio.TimerHandle] = {}
            self._failure: Optional[BaseException] = None
            self._failed = asyncio.Event()
            self._started = False
            self._stopped = False
            self.p2p = P2P(
                driver=self.driver,
                key=self._key,
                config=self.config,
                on_actions=self._handle,
                on_fatal=self._fatal,
            )
            self.rpc = RpcServer(
                driver=self.driver,
                host=self.config.rpc_host,
                port=self.config.rpc_port,
                submit_tx=self.submit_tx,
                max_body_bytes=limits.rpc_max_body_bytes,
                max_header_bytes=limits.rpc_max_header_bytes,
                max_connections=limits.rpc_max_connections,
                request_timeout_s=timeouts.rpc_request_ms / 1000,
                cors_origin=self.config.rpc_cors_origin,
                static_dir=self.config.rpc_static_dir if static_dir is None else os.fspath(static_dir),
                allowed_hosts=self.config.rpc_allowed_hosts,
                tx_check_address_share=limits.tx_check_address_share,
            )
        except BaseException:
            # Nothing of a node that could not be built stays behind: no lock on the store,
            # no claim on the sign guard.
            self._release_driver()
            self._store.close()
            raise

    # -- views -----------------------------------------------------------------------------

    @property
    def public_key(self) -> bytes:
        """The node key peers know this node by."""
        return self._key.public_key

    @property
    def height(self) -> int:
        return self.driver.height

    @property
    def p2p_port(self) -> int:
        return self.p2p.port

    @property
    def rpc_port(self) -> int:
        return self.rpc.port

    @property
    def failure(self) -> Optional[BaseException]:
        """What stopped the node, if something did."""
        return self._failure

    def add_route(self, method: str, pattern: str, handler: Handler) -> None:
        """Add an HTTP route (see ``RpcServer.add_route``)."""
        self.rpc.add_route(method, pattern, handler)

    # -- the driver's actions ----------------------------------------------------------------

    def _fatal(self, exc: BaseException) -> None:
        if self._failure is None:
            self._failure = exc
            _LOG.error("the node stops: %s", exc)
        self._failed.set()

    def _handle(self, actions: list[Action]) -> None:
        decided = committed = False
        for action in actions:
            if isinstance(action, Broadcast):
                self.p2p.broadcast_consensus(action.message)
            elif isinstance(action, ScheduleTimeout):
                self._schedule(action.timeout, action.delay_ms)
                committed = committed or action.timeout.step == NEW_HEIGHT  # by consensus or from a peer
            elif isinstance(action, Decide):
                decided = True
        if decided:
            self.p2p.announce_height()
        if committed:
            current = self.driver.core.height
            for timeout in [t for t in self._timers if t.height < current]:
                self._timers.pop(timeout).cancel()

    def _schedule(self, timeout: Timeout, delay_ms: int) -> None:
        if self._stopped or timeout in self._timers or len(self._timers) >= MAX_TIMERS:
            return  # the earlier timer for the same slot stands
        loop = asyncio.get_running_loop()
        self._timers[timeout] = loop.call_later(max(0, delay_ms) / 1000, self._fire, timeout)

    def _fire(self, timeout: Timeout) -> None:
        self._timers.pop(timeout, None)
        if self._stopped or self._failure is not None:
            return
        try:
            actions = self.driver.on_timeout(timeout)
        except MediVoteError as exc:
            self._fatal(exc)
            return
        except Exception as exc:  # noqa: BLE001 - never let a timer callback die silently
            _LOG.exception("unexpected error in a consensus timer")
            self._fatal(exc)
            return
        self._handle(actions)

    def submit_tx(self, tx: Tx) -> None:
        """Queue a client's transaction and pass it on to the peers.  Raises ``ValidationError`` if it is refused."""
        self.driver.submit_tx(tx)
        self.p2p.broadcast_tx(tx)

    # -- life cycle ----------------------------------------------------------------------------

    async def start(self) -> None:
        """Open the sockets and start consensus."""
        if self._started:
            return
        self._started = True
        try:
            await self.p2p.start()
            await self.rpc.start()
            self._handle(self.driver.start())
        except BaseException:
            await self.stop()
            raise

    def _release_driver(self) -> None:
        """Let the driver give up what it holds besides the store (its log files), if it holds any."""
        driver = getattr(self, "driver", None)
        close = getattr(driver, "close", None)  # a newer ChainDriver has it; the store is closed here
        if callable(close):
            try:
                close()
            except Exception:  # noqa: BLE001 - shutting down goes on whatever one step says
                _LOG.exception("could not close the chain driver")

    async def stop(self) -> None:
        """Stop timers, peers and the API, then close the store.  Safe to call more than once.

        The order matters.  Consensus stops first and at once: the timers are
        cancelled and the peers disconnected before this coroutine waits for
        anything, so from the moment ``stop`` is called the driver signs
        nothing more.  Then the API is stopped, the driver and the store are
        closed and the directories synced.  Whatever the driver signed before
        is on disk already: the sign guard is written before a signature is
        released, and a block is in the store before its ``Decide`` is seen.
        So a node stopped in the middle of a height starts again at that
        height and cannot sign a second, different message for a slot it has
        signed.  (A message that was signed but still waiting to be sent is
        lost, like in a crash.)
        """
        if self._stopped:
            return
        self._stopped = True
        for handle in self._timers.values():
            handle.cancel()
        self._timers.clear()
        try:
            try:
                await self.p2p.stop()  # drops every peer before its first wait
            finally:
                await self.rpc.stop()
        finally:
            self._release_driver()
            self._store.close()
            for directory in (self.layout.blocks_dir, self.layout.snapshots_dir, self.layout.guard_dir):
                try:
                    fsync_directory(directory)
                except OSError:
                    pass

    async def run(self, on_started: Optional[Callable[["Node"], None]] = None) -> None:
        """Run until cancelled (clean shutdown) or until the driver fails (``ChainError``).

        ``on_started`` is called once the sockets are open (the ports are known).
        """
        try:
            await self.start()
            if on_started is not None:
                on_started(self)
            await self._failed.wait()
        finally:
            await asyncio.shield(self.stop())
        raise ChainError(f"the node stopped: {self._failure}")


async def run_node(
    data_dir: PathLike,
    *,
    password: str,
    install_handlers: InstallHandlers,
    install_routes: Optional[InstallRoutes] = None,
    on_started: Optional[Callable[[Node], None]] = None,
    static_dir: Optional[PathLike] = None,
) -> None:
    """Run a node over ``data_dir`` until the task is cancelled.

    ``install_handlers`` registers the transaction handlers and end-of-block
    hooks on the ``ChainApp`` before any stored block is executed again.
    ``install_routes``, if given, is called with the ``Node`` once it is built
    and before it opens a socket: the place to call ``node.add_route`` (and to
    keep the node, for instance to ask it for the ports it got).
    ``on_started``, if given, is called with the ``Node`` once it listens.
    ``static_dir`` is passed on to ``Node``.

    Cancelling the task is the clean way to stop: consensus stops at once, the
    sockets are closed, the store is closed and the directories are synced
    before the cancellation is passed on.  Nothing here installs signal
    handlers; the caller decides which signals cancel the task.
    """
    node = Node(data_dir, password=password, install_handlers=install_handlers, static_dir=static_dir)
    if install_routes is not None:
        try:
            install_routes(node)
        except BaseException:
            await node.stop()
            raise
    await node.run(on_started)
