"""One node's deterministic core: consensus, the block store and the application, tied together.

``ConsensusCore`` decides one value at one height.  ``ChainDriver`` turns
that into a chain: it gives each height's core its values (blocks built by
the application from the mempool), stores what is decided, applies it to the
state and moves on to the next height.  It has no threads, sockets or sleeps.
The caller delivers messages and expired timers and carries out the actions
that come back, exactly as for a single core:

* ``Broadcast(message)``: send it to the other validators;
* ``ScheduleTimeout(timeout, delay_ms)``: call ``on_timeout(timeout)`` later;
* ``Decide(decision)``: information only.  By the time the caller sees it the
  block is already in the store and applied.

**From one height to the next.**  When a height is decided the driver appends
the block and its commit to the store (which verifies the commit), applies it
to the application, drops its transactions from the mempool, writes a state
snapshot, and prepares the core of the next height.  That core is started by
a timer of its own, ``Timeout(height, 0, NEW_HEIGHT)``, which the driver
schedules for the moment the chain's ``block_interval_ms`` after the block
that was just committed (immediately, if that has passed).  Two reasons:

* blocks then come at the pace the genesis document asks for instead of as
  fast as the validators can sign empty ones;
* every call into the driver finishes at most one height.  A validator that
  holds a quorum by itself (a one-validator chain) decides inside ``start``;
  starting the next height in the same call would never return.

Messages for the height after the current one are not lost while it is not
running yet: they are kept by that height's core and applied when it starts.

**Values.**  A consensus value is the canonical encoding of a block and its id
is the block hash.  ``value_id`` gives an id only to bytes that are the one
encoding of a block whose body matches its header, so the id commits to every
byte of the value.  ``validate_value`` additionally requires the next height,
a time that is not more than ``max_clock_drift_ms`` ahead of this node's
clock, and everything ``ChainApp.validate_block`` requires.

**Catching up.**  ``on_block`` takes a final block and its commit from a peer.
It is checked like a decision of this node's own core (commit first, since
that is cheap) and consensus continues at the next height.

**Restart.**  Constructing a driver over an existing store restores the
application: the newest snapshot whose root equals the ``state_root`` of the
stored block of its height is loaded, later blocks are replayed, and with no
usable snapshot everything is replayed from the genesis state.  A snapshot is
never trusted: one that does not decode, or whose root is not the stored
one, is ignored.  The sign guard file in ``guard_dir`` makes a restarted
validator unable to sign a second, different message for a slot it already
signed.

**Failure.**  If storing or applying a decided block fails, the driver halts:
every later call raises ``ChainError``.  Build a new driver over the same
directories; the store is the source of truth.  A block that was decided but
never reached the store is kept in ``unstored`` and can be given to the new
driver with ``on_block``; otherwise the node gets it from its peers like any
block it missed.

One case has no peers to help: a validator that holds a quorum by itself (a
one-validator chain).  If it loses a block it has already precommitted (the
process dies between the signature and the store), the restarted consensus
core knows from the sign guard that it voted but not for what, votes nil from
then on, and the height is never decided.  That needs a durable lock in the
consensus layer; this module cannot repair it.
"""

from __future__ import annotations

import logging
import os
import re
from typing import Callable, Optional, Union

from ..codec import MAX_SAFE_INT
from ..crypto.sigs import SigningKey
from ..errors import ChainError, MediVoteError, StorageError, ValidationError
from .app import ChainApp
from .block import Block, commit_finalises, commit_hash, compute_tx_root
from .commit import Commit
from .consensus import (
    Action,
    ConsensusCore,
    Decide,
    Decision,
    DuplicateVoteEvidence,
    Proposal,
    ScheduleTimeout,
    SignGuard,
    Timeout,
    TimeoutConfig,
    Vote,
)
from .genesis import Genesis, read_file_bounded, write_file_atomic
from .mempool import Mempool, MempoolFull
from .state import MAX_SNAPSHOT_BYTES, State
from .store import BlockStore
from .tx import Tx

NEW_HEIGHT = "new_height"
DEFAULT_SNAPSHOTS_KEPT = 2
MAX_EVIDENCE_KEPT = 1000

_LOG = logging.getLogger(__name__)
_SNAPSHOT_RE = re.compile(r"state-([0-9]{12})\.snap")
_SNAPSHOT_TMP_RE = re.compile(r"state-[0-9]{12}\.snap\.[0-9a-f]{16}\.tmp")
_DECODED_BLOCKS_KEPT = 8

PathLike = Union[str, "os.PathLike[str]"]


def _snapshot_name(height: int) -> str:
    return f"state-{height:012d}.snap"


class ChainDriver:
    """Consensus, storage and execution for one node.  See the module docstring."""

    def __init__(
        self,
        *,
        genesis: Genesis,
        store: BlockStore,
        app: ChainApp,
        key: Optional[SigningKey],
        guard_dir: Optional[PathLike],
        mempool: Optional[Mempool] = None,
        clock_ms: Callable[[], int],
        timeouts: TimeoutConfig = TimeoutConfig(),
        snapshot_dir: Optional[PathLike] = None,
        snapshot_every: int = 1,
        snapshots_kept: int = DEFAULT_SNAPSHOTS_KEPT,
    ) -> None:
        """Restore the application from ``store`` (and ``snapshot_dir``) and get ready for the next height.

        ``key`` is the validator key, or ``None`` for a node that only
        follows.  ``guard_dir`` holds the validator's sign guard file; with
        ``None`` the guard lives in memory and does not protect a restart.
        ``app`` must have its handlers registered and be at height 0 (or
        already hold the state of a stored block).  A snapshot is written
        every ``snapshot_every`` heights and the newest ``snapshots_kept``
        are kept.
        """
        if not isinstance(genesis, Genesis):
            raise ChainError("ChainDriver needs the genesis document")
        if not isinstance(store, BlockStore) or not isinstance(app, ChainApp):
            raise ChainError("ChainDriver needs a BlockStore and a ChainApp")
        if store.genesis.hash() != genesis.hash() or app.genesis.hash() != genesis.hash():
            raise ChainError("the store, the application and the driver must share one genesis document")
        if key is not None and not isinstance(key, SigningKey):
            raise ChainError("key must be a SigningKey or None")
        if mempool is not None and not isinstance(mempool, Mempool):
            raise ChainError("mempool must be a Mempool")
        if not callable(clock_ms):
            raise ChainError("clock_ms must be callable")
        if not isinstance(timeouts, TimeoutConfig):
            raise ChainError("timeouts must be a TimeoutConfig")
        for number in (snapshot_every, snapshots_kept):
            if isinstance(number, bool) or not isinstance(number, int) or number < 1:
                raise ChainError("snapshot_every and snapshots_kept must be positive integers")

        self._genesis = genesis
        self._store = store
        self._app = app
        self._key = key
        self._mempool = mempool if mempool is not None else Mempool()
        self._clock = clock_ms
        self._timeouts = timeouts
        self._snapshot_dir = None if snapshot_dir is None else os.fspath(snapshot_dir)
        self._snapshot_every = snapshot_every
        self._snapshots_kept = snapshots_kept
        self._halted: Optional[str] = None
        self._evidence: list[DuplicateVoteEvidence] = []
        self._decoded: dict[bytes, Block] = {}
        self._next: Optional[ConsensusCore] = None

        #: Height of the snapshot the state was restored from (0: none was used).
        self.restored_from = 0
        #: Number of stored blocks that were executed again to restore the state.
        self.replayed = 0
        #: Heights of snapshot files that were found and not used because they could not be trusted.
        self.ignored_snapshots: tuple[int, ...] = ()
        #: Why the last attempt to write a snapshot failed, if it did.
        self.snapshot_error: Optional[str] = None
        #: The final block and commit that could not be stored when the driver halted, if any.
        self.unstored: Optional[tuple[Block, Commit]] = None

        self._guard = SignGuard(None)
        if key is not None and guard_dir is not None:
            directory = os.fspath(guard_dir)
            try:
                os.makedirs(directory, exist_ok=True)
            except OSError as exc:
                raise StorageError(f"could not create {directory}: {exc}") from exc
            self._guard = SignGuard(os.path.join(directory, f"signguard-{key.public_key.hex()}.json"))
        if self._snapshot_dir is not None:
            try:
                os.makedirs(self._snapshot_dir, exist_ok=True)
            except OSError as exc:
                raise StorageError(f"could not create {self._snapshot_dir}: {exc}") from exc

        self._restore()
        self._core = self._new_core(self._store.height + 1)

    # -- restoring the state -----------------------------------------------------

    def _snapshots(self) -> list[tuple[int, str]]:
        """``(height, path)`` of every snapshot file, lowest height first."""
        if self._snapshot_dir is None:
            return []
        found = []
        try:
            names = os.listdir(self._snapshot_dir)
        except OSError as exc:
            raise StorageError(f"could not list {self._snapshot_dir}: {exc}") from exc
        for name in names:
            match = _SNAPSHOT_RE.fullmatch(name)
            if match:
                found.append((int(match.group(1)), os.path.join(self._snapshot_dir, name)))
        found.sort()
        return found

    def _restore(self) -> None:
        store, app = self._store, self._app
        if app.height > store.height:
            raise ChainError(
                f"the application is at height {app.height} but the block store ends at {store.height}"
            )
        if app.height == 0:
            ignored = []
            for height, path in reversed(self._snapshots()):
                if not 1 <= height <= store.height:
                    ignored.append(height)  # there is no stored block to check it against
                    continue
                block = store.get_block(height)
                try:
                    state = State.from_snapshot(read_file_bounded(path, MAX_SNAPSHOT_BYTES))
                except MediVoteError:
                    ignored.append(height)
                    continue
                if state.root() != block.header.state_root:
                    ignored.append(height)
                    continue
                app.restore(
                    state, height=height, last_time_ms=block.header.time_ms, last_block_hash=block.hash()
                )
                self.restored_from = height
                break
            self.ignored_snapshots = tuple(ignored)
        else:
            block = store.get_block(app.height)
            if (
                app.state_root != block.header.state_root
                or app.last_time_ms != block.header.time_ms
                or app.last_block_hash not in (None, block.hash())
            ):
                raise ChainError(f"the application does not hold the state of stored block {app.height}")
        for block, _ in store.iter_blocks(app.height + 1):
            try:
                app.apply_block(block)
            except ChainError as exc:
                raise ChainError(
                    f"stored block {block.header.height} cannot be executed by this application: {exc}"
                ) from exc
            self.replayed += 1

    def _write_snapshot(self, height: int) -> None:
        directory = self._snapshot_dir
        if directory is None or height % self._snapshot_every:
            return
        try:
            write_file_atomic(os.path.join(directory, _snapshot_name(height)), self._app.state.to_snapshot())
            self.snapshot_error = None
            snapshots = self._snapshots()
            for _, path in snapshots[: -self._snapshots_kept]:
                os.unlink(path)
            for name in os.listdir(directory):  # left behind by a crash in the middle of a write
                if _SNAPSHOT_TMP_RE.fullmatch(name):
                    os.unlink(os.path.join(directory, name))
        except (StorageError, OSError) as exc:
            # The block is safely in the store; a missing snapshot only makes the next restart slower.
            self.snapshot_error = str(exc)
            _LOG.warning("could not write the state snapshot for height %d: %s", height, exc)

    # -- read-only views -----------------------------------------------------------

    @property
    def genesis(self) -> Genesis:
        return self._genesis

    @property
    def store(self) -> BlockStore:
        return self._store

    @property
    def app(self) -> ChainApp:
        return self._app

    @property
    def mempool(self) -> Mempool:
        return self._mempool

    @property
    def height(self) -> int:
        """Height of the last committed block; 0 before the first."""
        return self._store.height

    @property
    def core(self) -> ConsensusCore:
        """The consensus core of the height being decided (``height + 1``)."""
        return self._core

    @property
    def evidence(self) -> tuple[DuplicateVoteEvidence, ...]:
        """Proofs of double voting seen so far (the newest ``MAX_EVIDENCE_KEPT`` of past heights)."""
        upcoming = () if self._next is None else self._next.evidence
        return tuple(self._evidence) + self._core.evidence + upcoming

    @property
    def halted(self) -> Optional[str]:
        """Why the driver stopped, or ``None`` while it is running."""
        return self._halted

    # -- the clock -------------------------------------------------------------------

    def _now(self) -> int:
        now = self._clock()
        if isinstance(now, bool) or not isinstance(now, int) or not 0 <= now <= MAX_SAFE_INT:
            raise ChainError("the clock must return a non-negative integer of milliseconds")
        return now

    def _next_block_time(self) -> int:
        """The time a block built right now would carry."""
        earliest = self._app.last_time_ms + 1
        try:
            return max(self._now(), earliest)
        except ChainError:
            return earliest

    # -- the application consensus sees (ConsensusApp) ----------------------------------

    def _decode(self, value: object) -> Optional[Block]:
        """The block ``value`` encodes, if it is the one encoding of a block whose body matches its header."""
        if not isinstance(value, bytes):
            return None
        known = self._decoded.get(value)
        if known is not None:
            return known
        try:
            block = Block.decode(value, max_bytes=self._genesis.params.max_block_bytes)
            if (
                block.encode() != value
                or block.header.tx_root != compute_tx_root(block.txs)
                or block.header.last_commit_hash != commit_hash(block.last_commit)
            ):
                return None
        except MediVoteError:
            return None
        while len(self._decoded) >= _DECODED_BLOCKS_KEPT:
            del self._decoded[next(iter(self._decoded))]
        self._decoded[value] = block
        return block

    def _build(self, height: int) -> Block:
        if self._key is None:
            raise ChainError("a node without a validator key does not propose")
        if height != self._store.height + 1:
            raise ChainError(f"cannot propose for height {height} on top of {self._store.height}")
        params = self._genesis.params
        time_ms = max(self._now(), self._app.last_time_ms + 1)
        prev_hash = self._store.tip_hash
        last_commit = self._store.get_commit(height - 1) if height > 1 else None
        proposer = self._key.public_key
        rejected: list[Tx] = []
        try:
            try:
                return self._app.build_block(
                    height=height,
                    time_ms=time_ms,
                    prev_hash=prev_hash,
                    proposer=proposer,
                    last_commit=last_commit,
                    candidates=self._mempool.take(params.max_txs_per_block, params.max_block_bytes),
                    rejected=rejected,
                )
            except ChainError as exc:
                # For instance an end-of-block hook that fails on what these
                # transactions did.  An empty block keeps the chain moving.
                _LOG.warning("could not build a block from the mempool at height %d: %s", height, exc)
                return self._app.build_block(
                    height=height,
                    time_ms=time_ms,
                    prev_hash=prev_hash,
                    proposer=proposer,
                    last_commit=last_commit,
                    candidates=(),
                )
        finally:
            self._mempool.remove([tx.tx_id for tx in rejected])

    def make_value(self, height: int, round_: int) -> bytes:
        """A new block for ``height``, encoded.  Empty bytes (no proposal) if none can be built."""
        try:
            return self._build(height).encode()
        except MediVoteError as exc:
            _LOG.warning("no proposal at height %r round %r: %s", height, round_, exc)
            return b""

    def value_id(self, value: bytes) -> Optional[bytes]:
        """The block hash, or ``None`` unless ``value`` is the canonical encoding of a consistent block."""
        block = self._decode(value)
        return None if block is None else block.hash()

    def validate_value(self, height: int, round_: int, value: bytes) -> bool:
        """True iff ``value`` is a block this node accepts as the next one.  Never raises."""
        try:
            block = self._decode(value)
            if block is None or block.header.height != height or height != self._store.height + 1:
                return False
            if block.header.time_ms > self._now() + self._genesis.params.max_clock_drift_ms:
                return False  # from too far in the future
            self._app.validate_block(block, prev_hash=self._store.tip_hash)
            return True
        except MediVoteError:
            return False

    # -- moving from one height to the next --------------------------------------------

    def _new_core(self, height: int) -> ConsensusCore:
        return ConsensusCore(
            chain_id=self._genesis.chain_id,
            height=height,
            validators=self._genesis.validators,
            key=self._key,
            app=self,
            sign_guard=self._guard,
            timeouts=self._timeouts,
            max_value_bytes=self._genesis.params.max_block_bytes,
        )

    def _check_running(self) -> None:
        if self._halted is not None:
            raise ChainError(f"the driver has halted ({self._halted}); build a new one")

    def _commit(self, block: Block, commit: Commit, *, own_decision: bool) -> ScheduleTimeout:
        """Store and apply a final block, then prepare the next height."""
        height = block.header.height
        stored = False
        try:
            # The application first: a block it rejects must never reach the store.
            self._app.validate_block(block, prev_hash=self._store.tip_hash)
            self._store.append(block, commit)
            stored = True
            self._app.apply_block(block)
        except BaseException as exc:
            # A peer's bad block changes nothing.  A failure after the store took the
            # block, or with a decision of our own core (which is delivered only once),
            # leaves this object out of step with the disk.
            if stored or own_decision or isinstance(exc, StorageError):
                self._halted = f"block {height} could not be committed: {exc}"
                if not stored:
                    self.unstored = (block, commit)
            raise
        self._mempool.mark_committed([tx.tx_id for tx in block.txs])
        self._write_snapshot(height)

        self._evidence.extend(self._core.evidence)
        del self._evidence[:-MAX_EVIDENCE_KEPT]
        upcoming, self._next = self._next, None
        if upcoming is not None and upcoming.height == height + 1:
            self._core = upcoming  # it already holds the messages that arrived early
        else:
            self._core = self._new_core(height + 1)
        self._decoded.clear()

        interval = self._genesis.params.block_interval_ms
        try:
            delay = min(interval, max(0, block.header.time_ms + interval - self._now()))
        except ChainError:
            delay = interval
        return ScheduleTimeout(Timeout(height + 1, 0, NEW_HEIGHT), delay)

    def _on_decision(self, decision: Decision) -> ScheduleTimeout:
        block = self._decode(decision.value)
        if block is None or decision.height != self._store.height + 1 or block.header.height != decision.height:
            self._halted = f"consensus decided something that is not block {self._store.height + 1}"
            raise ChainError(self._halted)
        return self._commit(block, decision.commit, own_decision=True)

    def _handle(self, actions: list[Action]) -> list[Action]:
        """Pass the core's actions on, committing the block when one of them is a decision."""
        out: list[Action] = []
        for action in actions:
            out.append(action)
            if isinstance(action, Decide):
                out.append(self._on_decision(action.decision))
        return out

    # -- entry points ----------------------------------------------------------------------

    def start(self) -> list[Action]:
        """Start consensus for the current height now.  Does nothing if it is already running."""
        self._check_running()
        return self._handle(self._core.start())

    def on_message(self, message: Union[Proposal, Vote]) -> list[Action]:
        """A consensus message from a peer.  Messages for other heights than the current and the next are dropped."""
        self._check_running()
        if not isinstance(message, (Proposal, Vote)):
            return []
        height = message.height
        if isinstance(height, bool) or not isinstance(height, int):
            return []
        core = self._core
        if height == core.height + 1:
            if self._next is None:
                self._next = self._new_core(height)
            core = self._next  # not started: it keeps the message until its height begins
        elif height != core.height:
            return []
        if isinstance(message, Proposal):
            return self._handle(core.on_proposal(message))
        return self._handle(core.on_vote(message))

    def on_timeout(self, timeout: Timeout) -> list[Action]:
        """A timer scheduled by an earlier action has expired."""
        self._check_running()
        if not isinstance(timeout, Timeout):
            return []
        if timeout.step == NEW_HEIGHT:
            if timeout.height != self._core.height:
                return []  # that height was reached another way
            return self._handle(self._core.start())
        return self._handle(self._core.on_timeout(timeout))

    def submit_tx(self, tx: Tx) -> None:
        """Validate ``tx`` against the committed state and queue it for a block.

        Raises ``ValidationError`` if it is invalid or already in a block,
        and ``MempoolFull`` (a ``ValidationError``) if there is no room.
        Submitting a transaction that is already queued does nothing.
        """
        if not isinstance(tx, Tx):
            raise ValidationError("not a transaction")
        if tx.tx_id in self._mempool:
            return
        if self._mempool.was_committed(tx.tx_id):
            raise ValidationError("transaction is already in a block")
        if not self._mempool.has_room_for(tx):
            raise MempoolFull("the mempool is full")
        self._app.check_tx(tx, time_ms=self._next_block_time())
        if not self._mempool.add(tx):
            raise MempoolFull("the mempool is full")

    def on_block(self, block: Block, commit: Commit) -> list[Action]:
        """A final block and its commit from a peer, for a node that fell behind.

        A block at or below the current height is ignored.  The next block is
        verified (the commit, then the block itself against the state),
        stored and applied, and consensus is set up for the height after it.
        Raises ``ChainError`` for a block that is further ahead (feed the
        missing ones first), is not final or is not valid.
        """
        self._check_running()
        if not isinstance(block, Block):
            raise ChainError("not a block")
        height = block.header.height
        if height <= self._store.height:
            return []
        if height != self._store.height + 1:
            raise ChainError(f"block {height} does not follow block {self._store.height}")
        if not commit_finalises(commit, self._genesis, height, block.hash()):
            raise ChainError(f"the commit does not finalise block {height}")
        return [self._commit(block, commit, own_decision=False)]
