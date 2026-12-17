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
that was just committed (immediately, if that has passed).  Every commit
returns that timer as its last action (after ``Decide``, or alone from
``on_block``).  The caller may feed it back as late as it likes: until then
the driver queues transactions and keeps the messages of the new height, and
uses them when it starts; feeding it back twice, or after the height was
reached another way, does nothing; and ``start()`` does the same as the timer
for a caller that lost it (a restart).  Two reasons for the timer:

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
byte of the value.  ``validate_value`` additionally requires everything
``ChainApp.validate_proposal`` requires: the next height, a time after the
previous block's and not more than ``max_clock_drift_ms`` ahead of this
node's clock, the right ``header.proposer``, no transaction that is already
in one of the last blocks, and a block the application can execute to the
state root it names.  The clock and the proposer are judged only when voting;
a block that arrives final (``on_block``, or this node's own decision) is not
refused for them.

``header.proposer`` must be the proposer the validator set assigns to the
block's height and the round it is proposed in.  The driver knows which round
that is from the proposal the block arrives in (``on_message`` reads the
``valid_round`` of every proposal that its round's proposer really signed):
a proposal with ``valid_round = -1`` offers a new block, which must name the
proposer of that very round; a proposal with ``valid_round = vr`` carries a
block forward from an earlier round (the consensus core votes for it only
with a quorum of prevotes from round ``vr``), and that block names the
proposer of the round it was new in, one of ``0..vr``.  Where the driver has
not seen the proposal (its own, or one read back from the write-ahead log)
the block must name the proposer of a round up to the one it is voted on in.
``app.py`` explains why the proposer of the *current* round cannot be
required of a block that is carried forward.

**Catching up.**  ``on_block`` takes a final block and its commit from a peer.
It is checked like a decision of this node's own core (commit first, since
that is cheap) and consensus continues at the next height.

**Restart.**  Constructing a driver over an existing store restores the
application: the newest snapshot whose root equals the ``state_root`` of the
stored block of its height is loaded, later blocks are replayed, and with no
usable snapshot everything is replayed from the genesis state.  A snapshot is
never trusted: one that does not decode, or whose root is not the stored
one, is ignored.  The application is also told what the last
``app.replay_window`` blocks under the restored state contained
(``ChainApp.note_committed``, from the block store), so that a restarted node
refuses a replayed transaction exactly as a node that executed those blocks
does.  The sign guard file in ``guard_dir`` makes a restarted
validator unable to sign a second, different message for a slot it already
signed; "A sign guard that knows less" below says what happens when that
file is gone or older than the validator.

**The write-ahead log.**  A validator with a ``guard_dir`` also runs consensus
over a write-ahead log (``consensus/wal.py``) kept in that directory, one file
per height: ``wal-<validator key>-<height>.log``.  The consensus core has its
round, its proposals, its votes and above all its *lock* on disk before it
releases the message that depends on them, and a driver built over the same
directory continues exactly where the last one stopped: same round, same
lock, the same signatures sent again.  Without the log a restarted validator
knows from the sign guard that it voted but not for what, and votes nil until
somebody shows it a quorum; a validator that is a quorum by itself would then
never decide that height again.

* The log of a height is closed when its block is stored and removed one
  block later (so that it is still there if the store turns out to have lost
  its last block), and at start every log of this validator for a height the
  store already has is removed.
* The log of a height that does not decide has no cap: a cap would turn a
  height that is slow to decide into one this validator can never sign again.
  What bounds it is the round.  No round ends without a quorum, so a
  validator that waits alone writes nothing however long it waits.  With a
  quorum that does not decide, a round adds its own entries (at most two
  proposals of up to the chain's block size, when the node is shown one and
  proposes one; under a kilobyte for a round of nil votes) and lasts
  ``delta_ms`` longer than the one before, so after a time T the log holds
  about ``sqrt(2 T / (3 delta_ms))`` rounds: some 340 after a day at the
  default 500 ms.  It is read whole at start.
* If the log cannot be written, the core stops signing for that height (it
  still follows and decides); if the log for a new height cannot be opened,
  the node follows that height without its key.  Either way ``wal_failed`` is
  true and ``wal_error`` says why, the chain goes on, and the next height
  starts with a new log and a validator that signs again.
* A log that is damaged when the driver is *constructed* raises
  ``StorageError``: the operator must look.  Removing the file is safe (the
  validator then starts from the sign guard alone, as described above).
* The log is locked while it is open.  One validator key in one guard
  directory belongs to one driver: constructing a second one over them in the
  same process **retires the first** (it is halted and its files are
  released), which is what a restart inside one process needs; in another
  process the constructor raises ``StorageError`` while the first is alive.
  ``close()`` releases the files without waiting for anything.
* ``use_wal=False`` gives the behaviour without a log.  A node without a
  validator key, or with a key that is not in the validator set, or without a
  ``guard_dir``, has none.

**A sign guard that knows less than the validator signed.**  The guard file
is what stops a second signature in a slot, and it can be lost, or put back
from a copy that is older than the validator.  Before the constructor gives
the key to a consensus core it therefore

1. raises the guard to the last signature in the write-ahead log of the
   height it is about to work on (``wal.reconcile_sign_guard``; the same is
   done for the log of every later height before its core gets the key): a
   guard that was lost while the log survived gets its record back exactly,
   and a guard and a log that hold different signatures for one slot raise
   ``StorageError``;
2. tells the guard the height of the block store
   (``SignGuard.note_chain_height``).  A guard with no record in a node that
   has blocks has lost its record (or the validator never signed; the two look
   alike), and the validator may have signed at the next height, so it signs
   nothing there.

``signing_blocked`` is ``None`` while the guard lets the validator sign at the
height being decided, and otherwise says in one sentence why it does not.
The states in which it does not, all of them logged as errors:

* **The guard directory was lost and the blocks were not.**  The node follows
  the chain for one height (store height + 1) without signing and signs again
  from the height after it, once the other validators have finalised a block
  without it.  A chain whose only validator this is cannot do that and stops:
  see the way out below.
* **The data directory was restored from a backup**
  (``medivote.backup.chain.restore_node`` leaves a restore marker).  The node
  follows the chain and signs **nothing**, at any height, until the operator
  has called ``medivote.backup.chain.allow_signing_after_restore(data_dir,
  signed_through)`` with the height the *network* has reached plus one, and
  has built a new driver (markers are read when the guard is opened).  After
  that it signs nothing at ``signed_through`` or below and signs from the
  height above it.
* **The guard file is an old copy.**  If one of the newest
  ``STALE_GUARD_COMMITS_READ`` commits in the block store carries this
  validator's signature for a height above the guard's record, the record
  was put back from a copy (a guard only moves forward).  The validator may
  have signed at the next height and sits it out, as with a lost guard.
  This is noticed only while such a commit is among the newest ones and no
  restore marker speaks; a guard and a block store that went back together
  look consistent, and only the marker protects them.
* A height that is ruled out is followed by a core that has no key and no
  log; the log of that height, if one was restored with the directory, is not
  read and is removed when the height has passed.

The operator's way out of all of them is the restore marker (documented in
``consensus/signguard.py``): ``allow_signing_after_restore`` for a restored
directory, or ``signguard.write_restore_marker(guard_dir,
RestoreMarker(restored_height, signed_through))`` for a guard directory that
was lost by itself.  ``signed_through`` is the operator's word that the
validator signed nothing above that height; it replaces rule 2, and the
validator signs from ``signed_through + 1``.  (For a lone validator that must
sign at the very next height that means ``signed_through`` = the height of
its block store, with a ``restored_height`` below it: the operator vouches
that the height it was working on was not signed.)  A new driver must be
built afterwards.  Nothing in this module writes or removes a marker.

What cannot be noticed here: a guard directory that is lost while the block
store is *empty* (nothing says that the validator ever ran), and a block store
that was rolled back together with the guard.  Write the marker before such a
validator is started.  One case of it is noticed: write-ahead logs of this
validator in a guard directory that has neither its guard file nor its lock
file, over a block store that is empty or ends more than two heights below
the newest log, raise ``StorageError`` from the constructor unless the log of
the next height gives the guard its record back.

**The mempool.**  ``submit_tx`` knows a transaction by its ``content_id``: a
statement that is queued, or was recently committed, is not taken again under
another signature.  (The pool's memory of committed transactions is hygiene;
the rule that binds every node is the application's replay window, which
``check_tx``, proposal validation and block application all apply.)  What
``check_tx`` refuses is remembered (bounded) until the next block, so that
refusing it again is cheap: for the very same bytes a dictionary lookup, with
no signature check.  After every block the
pool is told (``Mempool.block_committed``: transactions that waited too long
are dropped) and up to ``revalidate_per_block`` pending transactions, least
recently checked first, are validated again against the new state; the ones
that fail are removed.  ``stale_dropped`` counts both.  Validating again is
bounded by work as well as by number: after the first transaction it stops
before the ones checked cost more than a quarter of the block work limit
(``ChainApp.max_block_cost``), or sixteen ballots with large rings would hold
the node up for seconds after every block.  A proposer takes its candidates
within the same limit (``Mempool.take`` with ``ChainApp.tx_cost``).

**Misbehaviour.**  ``evidence`` (two votes in one slot) and
``proposal_evidence`` (two proposals for one round) are proofs anybody can
check with ``consensus.verify_evidence``.  The driver collects them from the
core of every height, including the one that is not started yet, and keeps
the newest ``MAX_EVIDENCE_KEPT`` of each kind from past heights.  Nothing is
done with them here: they are for the operator and the layer above.

**Failure.**  If storing or applying a decided block fails, the driver halts:
every later call raises ``ChainError``.  Build a new driver over the same
directories; the store is the source of truth.  A block that was decided but
never reached the store is kept in ``unstored`` and can be given to the new
driver with ``on_block``; otherwise the node gets it from its peers like any
block it missed.

A validator that holds a quorum by itself (a one-validator chain) has no
peers to get such a block from, and does not need them: its lock is in the
write-ahead log, so the new driver proposes the same block again and decides
it.  (With ``use_wal=False``, or without a ``guard_dir``, that height would
never be decided.)

**Restart points.**  Between the decision and the store: above.  Between the
store and the application: the new driver replays the block from the store.
Between the application and the snapshot, or in the middle of writing one:
an older snapshot is used and the blocks after it are replayed; a partly
written snapshot has another name and is removed.  After the snapshot and
before the log is retired: the stale log is removed at start.
"""

from __future__ import annotations

import logging
import os
import re
import weakref
from typing import Callable, Optional, Union

from ..codec import MAX_SAFE_INT
from ..crypto.sigs import SigningKey
from ..errors import ChainError, MediVoteError, StorageError, ValidationError
from .app import DEFAULT_TX_COST, ChainApp
from .block import Block, commit_finalises, commit_hash, compute_tx_root
from .commit import Commit
from .consensus import (
    Action,
    ConsensusCore,
    Decide,
    Decision,
    DuplicateProposalEvidence,
    DuplicateVoteEvidence,
    Evidence,
    Proposal,
    ScheduleTimeout,
    SignGuard,
    Timeout,
    TimeoutConfig,
    Vote,
    SignRecord,
    WriteAheadLog,
    verify_proposal,
)
from .consensus.signguard import LOCK_SUFFIX
from .consensus.wal import reconcile_sign_guard
from .genesis import Genesis, read_file_bounded, write_file_atomic
from .mempool import Mempool, MempoolFull
from .state import MAX_SNAPSHOT_BYTES, State
from .store import BlockStore
from .tx import Tx

NEW_HEIGHT = "new_height"
DEFAULT_SNAPSHOTS_KEPT = 2
MAX_EVIDENCE_KEPT = 1000  # of each kind, from past heights
DEFAULT_REVALIDATE_PER_BLOCK = 16
STALE_GUARD_COMMITS_READ = 16  # newest commits searched for this validator's own signature at start
RECHECK_SHARE_OF_BLOCK_COST = 4  # re-validation after a block may cost a quarter of a block's work limit

_LOG = logging.getLogger(__name__)
_SNAPSHOT_RE = re.compile(r"state-([0-9]{12})\.snap")
_SNAPSHOT_TMP_RE = re.compile(r"state-[0-9]{12}\.snap\.[0-9a-f]{16}\.tmp")
_DECODED_BLOCKS_KEPT = 8
_PROPOSAL_NOTES_KEPT = 512  # (height, round, block) -> valid_round, for the current and the next height
_WAL_RE = re.compile(r"wal-([0-9a-f]{64})-([0-9]{12})\.log")

PathLike = Union[str, "os.PathLike[str]"]

# (guard directory, validator key) -> the driver that signs with them in this process.
_LIVE: "weakref.WeakValueDictionary[tuple[str, bytes], ChainDriver]" = weakref.WeakValueDictionary()


def _snapshot_name(height: int) -> str:
    return f"state-{height:012d}.snap"


def _wal_name(public_key: bytes, height: int) -> str:
    return f"wal-{public_key.hex()}-{height:012d}.log"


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
        use_wal: bool = True,
        revalidate_per_block: int = DEFAULT_REVALIDATE_PER_BLOCK,
        check_budget: Optional[int] = None,
    ) -> None:
        """Restore the application from ``store`` (and ``snapshot_dir``) and get ready for the next height.

        ``key`` is the validator key, or ``None`` for a node that only
        follows.  ``guard_dir`` holds the validator's sign guard file and its
        consensus write-ahead log; with ``None`` the guard lives in memory,
        there is no log, and nothing protects a restart.  ``use_wal=False``
        keeps the guard file and leaves the log out.
        ``app`` must have its handlers registered and be at height 0 (or
        already hold the state of a stored block).  A snapshot is written
        every ``snapshot_every`` heights and the newest ``snapshots_kept``
        are kept.  After every block up to ``revalidate_per_block`` pending
        transactions are validated again (0: none).  ``check_budget`` is the
        most work ``submit_tx`` may spend on validating transactions between
        two blocks, in the units of the block work limit (``None``: no
        bound; see ``submit_tx``).

        Raises ``StorageError`` if the guard directory, the sign guard or the
        write-ahead log of the current height cannot be used.  Retires an
        earlier driver of this process that uses the same key in the same
        ``guard_dir`` (module docstring, "The write-ahead log").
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
        if not isinstance(use_wal, bool):
            raise ChainError("use_wal must be True or False")
        if isinstance(revalidate_per_block, bool) or not isinstance(revalidate_per_block, int) or revalidate_per_block < 0:
            raise ChainError("revalidate_per_block must be a non-negative integer")
        if check_budget is not None and (
            isinstance(check_budget, bool) or not isinstance(check_budget, int) or check_budget < 1
        ):
            raise ChainError("check_budget must be a positive integer or None")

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
        self._revalidate_per_block = revalidate_per_block
        self._check_budget = check_budget
        self._check_spent = 0  # what submit_tx has validated since the rejections were last forgotten
        self._check_epoch = 0  # counts how often that sum was set back to nothing
        self._halted: Optional[str] = None
        self._evidence: list[DuplicateVoteEvidence] = []
        self._proposal_evidence: list[DuplicateProposalEvidence] = []
        self._decoded: dict[bytes, Block] = {}
        self._next: Optional[ConsensusCore] = None
        self._wal_dir: Optional[str] = None  # where the logs are; None: this node has none
        self._wals: dict[int, WriteAheadLog] = {}  # height -> its open log
        self._wal_errors: dict[int, str] = {}  # height -> why this node does not sign at it
        self._slot: Optional[tuple[str, bytes]] = None  # our entry in _LIVE
        # Write-ahead logs of this validator lay in a guard directory that held no sign guard.
        self._orphan_logs: tuple[int, ...] = ()
        self._refusals_logged: set[int] = set()  # heights whose "not signing" was reported
        # (height of the guard's record, a later block this validator signed, the height through
        # which it therefore does not sign): the guard file is older than the validator
        self._stale_guard: Optional[tuple[int, int, int]] = None
        self._rejects_from: Optional[int] = None  # the time of the first rejection the pool remembers
        # (height, round, block hash) -> the valid_round of the first proposal for them that
        # the round's proposer signed; see _note_proposal
        self._proposal_rounds: dict[tuple[int, int, bytes], int] = {}
        self._proposal_notes_by: dict[bytes, int] = {}  # proposer -> how many of those notes are its own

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
        #: Pending transactions dropped because they went stale or waited too long.
        self.stale_dropped = 0

        self._guard = SignGuard(None)
        guard_directory: Optional[str] = None
        if key is not None and guard_dir is not None:
            directory = os.fspath(guard_dir)
            try:
                os.makedirs(directory, exist_ok=True)
            except OSError as exc:
                raise StorageError(f"could not create {directory}: {exc}") from exc
            guard_directory = directory
        if self._snapshot_dir is not None:
            try:
                os.makedirs(self._snapshot_dir, exist_ok=True)
            except OSError as exc:
                raise StorageError(f"could not create {self._snapshot_dir}: {exc}") from exc

        self._restore()

        # Only now, with everything else in order, take the key over from an earlier driver.
        if key is not None and guard_directory is not None:
            # (read the guard first: if it is damaged, nothing has been taken from anybody yet)
            guard_path = os.path.join(guard_directory, f"signguard-{key.public_key.hex()}.json")
            # What lay here before this driver created anything (opening a guard creates its lock file).
            if not os.path.lexists(guard_path) and not os.path.lexists(guard_path + LOCK_SUFFIX):
                self._orphan_logs = self._log_heights(guard_directory, key.public_key)
            guard = SignGuard(guard_path)
            self._slot = (os.path.realpath(guard_directory), key.public_key)
            self._retire_predecessor()
            self._guard = guard
            if use_wal and key.public_key in genesis.validators:
                self._wal_dir = guard_directory
                self._remove_wals(self._store.height)
        try:
            self._core = self._new_core(self._store.height + 1, strict=True, tell_guard=True)
        except BaseException:
            self._release()
            raise

    # -- one key, one guard directory, one driver ------------------------------------

    def _retire_predecessor(self) -> None:
        assert self._slot is not None
        earlier = _LIVE.get(self._slot)
        if earlier is not None and earlier is not self:
            earlier._release()
            if earlier._halted is None:
                earlier._halted = "another driver took over this validator's guard directory"
        _LIVE[self._slot] = self

    def _release(self) -> None:
        """Close the write-ahead logs and the sign guard and give up the claim on the guard directory.

        The guard is closed here and not left to the garbage collector: its lock on the guard
        file would otherwise be held for as long as anything (a traceback, a reference cycle)
        keeps this object alive, and another process could not take the validator over.  A
        closed guard authorizes nothing, and its record (``last_signed``) can still be read.
        """
        for wal in self._wals.values():
            wal.close()
        self._wals.clear()
        self._guard.close()
        if self._slot is not None and _LIVE.get(self._slot) is self:
            del _LIVE[self._slot]

    def close(self) -> None:
        """Stop this driver for good and release its write-ahead log and its sign guard (at once:
        the lock on the guard file is free when this returns, not when the object is collected).

        Every later call raises ``ChainError``.  The block store is the
        caller's and is not closed.  Closing twice is harmless.
        """
        self._release()
        if self._halted is None:
            self._halted = "the driver was closed"

    def _halt(self, reason: str) -> None:
        self._halted = reason
        self._release()  # nothing is signed any more: let a new driver have the log

    # -- the write-ahead log -----------------------------------------------------------

    def _wal_path(self, height: int) -> Optional[str]:
        if self._wal_dir is None or self._key is None:
            return None
        return os.path.join(self._wal_dir, _wal_name(self._key.public_key, height))

    def _remove_wals(self, up_to: int) -> None:
        """Close and delete this validator's logs for heights ``<= up_to``.  Best effort."""
        if self._wal_dir is None or self._key is None:
            return
        for height in [h for h in self._wals if h <= up_to]:
            self._wals.pop(height).close()
        mine = self._key.public_key.hex()
        try:
            names = os.listdir(self._wal_dir)
        except OSError as exc:
            _LOG.warning("could not list %s to remove old write-ahead logs: %s", self._wal_dir, exc)
            return
        for name in names:
            match = _WAL_RE.fullmatch(name)
            if match and match.group(1) == mine and int(match.group(2)) <= up_to:
                try:
                    os.unlink(os.path.join(self._wal_dir, name))
                except OSError as exc:
                    _LOG.warning("could not remove the old write-ahead log %s: %s", name, exc)

    def _note_wal_failure(self) -> None:
        """Record (once per height) that a core has stopped signing because of its log."""
        for core in (self._core, self._next):
            if core is not None and core.wal_failed and core.height not in self._wal_errors:
                self._wal_errors[core.height] = (
                    f"the write-ahead log could not be written at height {core.height}: "
                    "this validator does not sign again before the next height"
                )
                _LOG.error("%s", self._wal_errors[core.height])

    # -- a sign guard that may know less than the validator signed ---------------------

    @staticmethod
    def _log_heights(directory: str, public_key: bytes) -> tuple[int, ...]:
        """The heights of the write-ahead logs of ``public_key`` in ``directory``, lowest first."""
        mine = public_key.hex()
        try:
            names = os.listdir(directory)
        except OSError as exc:
            raise StorageError(f"could not list {directory}: {exc}") from exc
        matches = (_WAL_RE.fullmatch(name) for name in names)
        return tuple(sorted(int(m.group(2)) for m in matches if m and m.group(1) == mine))

    def _tell_guard(self) -> None:
        """Tell the sign guard how far the block store has got (module docstring, "A sign guard
        that knows less").  Called once, after the guard was brought up to the log of the next
        height and before anything can be signed.  Raises ``StorageError``."""
        guard, height = self._guard, self._store.height
        if guard.path is None:
            return
        logs = self._orphan_logs
        told = guard.blocked_by_restore or guard.restore_floor is not None  # the operator has spoken
        if logs and guard.last is None and not told and (height == 0 or logs[-1] > height + 2):
            # The guard's own files are gone and its logs are not, and nothing bounds what this
            # validator signed: an empty block store, or one that ends below its own logs.
            # Opening the guard created a lock file; without it the directory is as it was found,
            # so that the next start sees the same thing and not a guard that never signed.
            guard.close()
            try:
                os.unlink(guard.path + LOCK_SUFFIX)
            except OSError:
                pass
            raise StorageError(
                f"write-ahead logs of this validator up to height {logs[-1]} are in "
                f"{os.path.dirname(guard.path)} without its sign guard, and the block store ends at "
                f"height {height}: put the sign guard file back, or write a restore marker that says "
                "through which height the validator may have signed, or remove the logs if this "
                "validator has never signed on this chain"
            )
        guard.note_chain_height(height, log_exists=bool(logs))
        # A record that is older than a block this validator signed: the file was put back from
        # an old copy (without a restore marker, or the operator would have spoken).
        last, me = guard.last, None if self._key is None else self._key.public_key
        if last is not None and me is not None and not told:
            for at in range(height, max(last.height, height - STALE_GUARD_COMMITS_READ), -1):
                if any(sig.validator == me for sig in self._store.get_commit(at).signatures):
                    self._stale_guard = (last.height, at, height + 1)
                    break

    def _refusal(self, height: int) -> Optional[str]:
        """Why the sign guard allows no signature at all at ``height``, in one sentence; ``None`` if it may."""
        guard = self._guard
        if self._key is None or guard.path is None or self._key.public_key not in self._genesis.validators:
            return None
        if guard.blocked_by_restore:
            return (
                "this validator was restored from a backup and signs nothing until the operator has "
                "said through which height it may have signed with 'medivote backup allow-signing' "
                "(medivote.backup.chain.allow_signing_after_restore) and the node was restarted"
            )
        floor = guard.restore_floor
        if floor is not None and height <= floor:
            return (
                f"this validator was restored from a backup and may have signed through height {floor}: "
                f"it follows the chain without signing and signs again from height {floor + 1}"
            )
        if self._stale_guard is not None and height <= self._stale_guard[2]:
            recorded, signed, floor = self._stale_guard
            return (
                f"the sign guard record of this validator is for height {recorded} but its signature is "
                f"in the commit of block {signed}, so the guard file is an old copy and it may already "
                f"have signed at height {floor}: it follows the chain without signing and signs again "
                f"from height {floor + 1}"
            )
        floor = guard.missing_record_floor
        if floor is not None and height <= floor:
            return (
                f"the sign guard record of this validator is missing although the node has blocks, so it "
                f"may already have signed at height {floor}: it follows the chain without signing and "
                f"signs again from height {floor + 1}"
            )
        return None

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
        # The application refuses a transaction that is in one of the last blocks.  It knows
        # the blocks it executes; the ones under a restored state it must be told.
        for height in range(max(1, app.height - app.replay_window + 1), app.height + 1):
            app.note_committed(height, [tx.content_id for tx in store.get_block(height).txs])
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
        except Exception as exc:
            # The block is safely in the store; a missing snapshot only makes the next restart slower.
            # (Anything, not only I/O errors: a state too large for memory must not stop the chain.)
            self.snapshot_error = str(exc) or type(exc).__name__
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
        """Proofs of double voting seen so far, oldest first: the newest ``MAX_EVIDENCE_KEPT``
        of past heights, then everything from the heights being decided."""
        upcoming = () if self._next is None else self._next.evidence
        return tuple(self._evidence) + self._core.evidence + upcoming

    @property
    def proposal_evidence(self) -> tuple[DuplicateProposalEvidence, ...]:
        """Proofs that a proposer signed two different proposals for one round, kept like ``evidence``."""
        upcoming = () if self._next is None else self._next.proposal_evidence
        return tuple(self._proposal_evidence) + self._core.proposal_evidence + upcoming

    @property
    def all_evidence(self) -> tuple[Evidence, ...]:
        """``evidence`` followed by ``proposal_evidence``; each item passes ``verify_evidence``."""
        return self.evidence + self.proposal_evidence

    @property
    def wal_path(self) -> Optional[str]:
        """The write-ahead log of the height being decided, or ``None`` if this node keeps none."""
        return self._wal_path(self._core.height)

    @property
    def wal_error(self) -> Optional[str]:
        """Why this validator is not signing at the current height because of its log, or ``None``."""
        self._note_wal_failure()
        return self._wal_errors.get(self._core.height)

    @property
    def wal_failed(self) -> bool:
        """True while this validator is silent at the current height because its log failed."""
        return self.wal_error is not None

    @property
    def signing_blocked(self) -> Optional[str]:
        """Why this validator signs nothing at the height being decided although it has a key,
        in one sentence; ``None`` if its sign guard lets it sign.  (Module docstring, "A sign
        guard that knows less".  A failed log is reported by ``wal_error`` instead.)"""
        return self._refusal(self._core.height)

    @property
    def last_signed(self) -> Optional[SignRecord]:
        """The last message this validator signed: its ``height``, ``round``, ``step`` and the
        digest of what was signed.  ``None`` for a node without a key and for a validator that
        has not signed.  It is the sign guard's record, so it also shows what an earlier run of
        this validator signed (with a ``guard_dir``), and nothing can be changed through it."""
        return None if self._key is None else self._guard.last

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
                    candidates=self._mempool.take(
                        params.max_txs_per_block,
                        params.max_block_bytes,
                        max_cost=self._app.max_block_cost,
                        cost=self._app.tx_cost,
                    ),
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
            self.stale_dropped += len(rejected)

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
            if isinstance(round_, bool) or not isinstance(round_, int) or round_ < 0:
                return False
            self._app.validate_proposal(
                block,
                prev_hash=self._store.tip_hash,
                now_ms=self._now(),
                round_=round_,
                valid_round=self._proposal_rounds.get((height, round_, block.hash())),
            )
            return True
        except MediVoteError:
            return False

    def _note_proposal(self, proposal: Proposal) -> None:
        """Remember whether ``proposal`` offers its block as new or carries it forward.

        ``validate_value`` is not told, and needs it to judge ``header.proposer``.
        Only a proposal signed by the proposer of its round counts (anybody can
        send one with another ``valid_round``), and the first one for a round
        and block stays: the consensus core keeps the first one too.  Bounded,
        in all and for each proposer (an equal share each, so that no
        validator can use up the room of the others); beyond the bound
        ``validate_value`` falls back to the weaker rule.  Never raises.
        """
        try:
            if len(self._proposal_rounds) >= _PROPOSAL_NOTES_KEPT:
                return
            height, round_ = proposal.height, proposal.round
            if isinstance(round_, bool) or not isinstance(round_, int) or round_ < 0:
                return
            validators = self._genesis.validators
            if proposal.proposer != validators.proposer(height, round_):
                return
            # Each validator has its own share of the memory.  A proposer can sign any number
            # of proposals for rounds of its own, far ahead and for blocks nobody will see
            # again; without shares one validator could fill the memory and make this node
            # judge everybody else's blocks by the weaker rule.
            share = max(1, _PROPOSAL_NOTES_KEPT // len(validators))
            if self._proposal_notes_by.get(proposal.proposer, 0) >= share:
                return
            value_id = self.value_id(proposal.value)
            if value_id is None or (height, round_, value_id) in self._proposal_rounds:
                return
            if verify_proposal(proposal, self._genesis.chain_id, value_id, self._genesis.params.max_block_bytes):
                self._proposal_rounds[(height, round_, value_id)] = proposal.valid_round
                self._proposal_notes_by[proposal.proposer] = self._proposal_notes_by.get(proposal.proposer, 0) + 1
        except MediVoteError:
            return

    # -- moving from one height to the next --------------------------------------------

    def _make_core(self, height: int, key: Optional[SigningKey], wal: Optional[WriteAheadLog]) -> ConsensusCore:
        return ConsensusCore(
            chain_id=self._genesis.chain_id,
            height=height,
            validators=self._genesis.validators,
            key=key,
            app=self,
            sign_guard=self._guard,
            timeouts=self._timeouts,
            max_value_bytes=self._genesis.params.max_block_bytes,
            wal=wal,
        )

    def _new_core(self, height: int, *, strict: bool = False, tell_guard: bool = False) -> ConsensusCore:
        """The core of ``height``, over its write-ahead log if this node keeps one.

        Before the core gets the key, the sign guard is raised to what the log
        of ``height`` shows as signed (``wal.reconcile_sign_guard``) and, with
        ``tell_guard`` (the constructor), told how far the block store has got.
        A height at which the guard then allows nothing at all (``_refusal``)
        gets a core without the key and without the log: the node follows it.

        If the log cannot be used, or disagrees with the guard: with ``strict``
        the ``StorageError`` is raised (the constructor); otherwise the core is
        given no key, so the node follows this height without signing, and
        ``wal_error`` says so.
        """
        path = self._wal_path(height)
        wal: Optional[WriteAheadLog] = None
        new_log = path is not None and not os.path.lexists(path)
        try:
            # A height a restore marker rules out is not signed at whatever its log says: leave the log alone.
            if path is not None and self._refusal(height) is None:
                assert self._key is not None
                chain_id, me = self._genesis.chain_id, self._key.public_key
                # The log must take any value the core takes: a block of the chain's largest size.
                wal = WriteAheadLog(path, max_value_bytes=self._genesis.params.max_block_bytes)
                reconcile_sign_guard(self._guard, wal.begin(chain_id, height, me), chain_id, height, me)
            if tell_guard:
                self._tell_guard()
            refusal = self._refusal(height)
            if refusal is not None:
                if wal is not None:
                    wal.close()
                    if new_log and path is not None:  # opened only to learn that it is not needed
                        try:
                            os.unlink(path)
                        except OSError:
                            pass
                if height not in self._refusals_logged:
                    self._refusals_logged.add(height)
                    _LOG.error("not signing at height %d: %s", height, refusal)
                return self._make_core(height, None, None)
            if wal is None:
                return self._make_core(height, self._key, None)
            core = self._make_core(height, self._key, wal)  # replays the log
        except StorageError as exc:
            if wal is not None:
                wal.close()
            if strict:
                raise
            self._wal_errors[height] = f"the write-ahead log for height {height} cannot be used: {exc}"
            _LOG.error("%s; following this height without signing", self._wal_errors[height])
            return self._make_core(height, None, None)
        self._wals[height] = wal
        return core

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
                if not stored:
                    self.unstored = (block, commit)
                self._halt(f"block {height} could not be committed: {exc}")
            raise
        try:
            self._move_on(block)
        except BaseException as exc:
            # The block is stored and applied but this object did not get to the next height.
            # Left alone it would wait for ever without saying so.
            self._halt(f"block {height} was committed but the driver could not go on: {exc}")
            raise

        interval = self._genesis.params.block_interval_ms
        try:
            delay = min(interval, max(0, block.header.time_ms + interval - self._now()))
        except ChainError:
            delay = interval
        return ScheduleTimeout(Timeout(height + 1, 0, NEW_HEIGHT), delay)

    def _move_on(self, block: Block) -> None:
        """Everything between a block being applied and the next height being ready."""
        height = block.header.height
        self._after_block(block)
        self._write_snapshot(height)

        self._note_wal_failure()
        self._evidence.extend(self._core.evidence)
        self._proposal_evidence.extend(self._core.proposal_evidence)
        # (``del items[:-0]`` would empty the list, hence the max)
        del self._evidence[: max(0, len(self._evidence) - MAX_EVIDENCE_KEPT)]
        del self._proposal_evidence[: max(0, len(self._proposal_evidence) - MAX_EVIDENCE_KEPT)]
        # The log of this height has done its work.  It is closed now and deleted one block
        # later: if the store turns out to have lost this block, the lock is still on disk.
        finished = self._wals.pop(height, None)
        if finished is not None:
            finished.close()
        self._remove_wals(height - 1)
        for old in [h for h in self._wal_errors if h <= height]:
            del self._wal_errors[old]
        self._refusals_logged = {h for h in self._refusals_logged if h > height}
        upcoming, self._next = self._next, None
        if upcoming is not None and upcoming.height == height + 1:
            self._core = upcoming  # it already holds the messages that arrived early
        else:
            self._core = self._new_core(height + 1)
        self._decoded.clear()
        for past in [key for key in self._proposal_rounds if key[0] <= height]:
            del self._proposal_rounds[past]
        self._proposal_notes_by.clear()
        for at, round_, _ in self._proposal_rounds:
            proposer = self._genesis.validators.proposer(at, round_)
            self._proposal_notes_by[proposer] = self._proposal_notes_by.get(proposer, 0) + 1

    def _after_block(self, block: Block) -> None:
        """Bring the mempool up to date with a block that was just applied.  Never raises."""
        pool = self._mempool
        try:
            self._rejects_from = None
            self._check_spent = 0
            self._check_epoch += 1
            self.stale_dropped += len(pool.block_committed(block.txs))
            if self._revalidate_per_block:
                time_ms = self._next_block_time()
                stale: list[Tx] = []
                # Checking again is work like any other: after the first transaction, stop before
                # it comes to more than a share of what a block may cost (the rest are due next time).
                budget, spent = self._app.max_block_cost // RECHECK_SHARE_OF_BLOCK_COST, 0
                for tx in pool.due_for_recheck(self._revalidate_per_block):
                    try:
                        cost = self._app.tx_cost(tx)
                        if spent and spent + cost > budget:
                            break
                        spent += cost
                        self._app.check_tx(tx, time_ms=time_ms)
                    except ValidationError:
                        stale.append(tx)
                    else:
                        pool.mark_checked(tx)
                pool.remove(stale)
                self.stale_dropped += len(stale)
        except Exception:  # the block is committed; a mempool that misbehaves must not undo that
            _LOG.warning("could not bring the mempool up to date after block %d", block.header.height, exc_info=True)

    def _on_decision(self, decision: Decision) -> ScheduleTimeout:
        block = self._decode(decision.value)
        if block is None or decision.height != self._store.height + 1 or block.header.height != decision.height:
            reason = f"consensus decided something that is not block {self._store.height + 1}"
            self._halt(reason)
            raise ChainError(reason)
        return self._commit(block, decision.commit, own_decision=True)

    def _handle(self, actions: list[Action]) -> list[Action]:
        """Pass the core's actions on, committing the block when one of them is a decision."""
        out: list[Action] = []
        for action in actions:
            out.append(action)
            if isinstance(action, Decide):
                out.append(self._on_decision(action.decision))
        self._note_wal_failure()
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
            self._note_proposal(message)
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

    def _roll_checks(self) -> int:
        """Forget the refusals, and what validating has cost, if a block interval of the clock has
        passed since the first of them.  Returns the time a block built now would carry."""
        now = self._next_block_time()
        if self._rejects_from is None or not 0 <= now - self._rejects_from < self._genesis.params.block_interval_ms:
            self._mempool.forget_rejects()
            self._rejects_from = now
            self._check_spent = 0
            self._check_epoch += 1
        return now

    @property
    def check_budget(self) -> Optional[int]:
        """The most work ``submit_tx`` spends on validating between two blocks; ``None``: no bound."""
        return self._check_budget

    @property
    def check_spent(self) -> int:
        """What ``submit_tx`` has spent on validating since that sum was last set back (``check_window``)."""
        return self._check_spent

    def check_window(self) -> int:
        """A number that changes whenever ``check_spent`` starts again from nothing: with every
        block, and when the clock has moved a block interval since the first transaction that
        was validated.  Calling this sets the sum back if that is due, exactly as the next
        ``submit_tx`` would, so that a caller who keeps its own accounts beside the driver's
        (the HTTP server keeps one per remote address) starts them again at the same moment."""
        self._roll_checks()
        return self._check_epoch

    def submit_tx(self, tx: Tx) -> None:
        """Validate ``tx`` against the committed state and queue it for a block.

        Raises ``ValidationError`` if it is invalid or already in a block,
        and ``MempoolFull`` (a ``ValidationError``) if there is no room.
        Submitting a transaction that is already queued does nothing.

        "Already" goes by ``Tx.content_id``: the same statement by the same
        sender under another signature is the same transaction (a copy whose
        signature does not verify is refused, not ignored).  A transaction
        that was refused since the last block is refused again without being
        validated again; the message then starts with "rejected recently".
        For the very same bytes that costs two dictionary lookups: neither
        the signature nor the handler is looked at.

        Validating is the expensive part, and it happens on the thread that
        runs consensus: transactions that are new every time (unsigned ones
        cost their sender nothing) can keep a validator from voting in time.
        With a ``check_budget`` the driver validates, between two blocks (or
        within one block interval of its clock, whichever ends first), one
        transaction and then only as many as cost no more than the budget
        together (``ChainApp.tx_cost``; a refused one has cost its work
        too, and so has one that turns out to be queued already under
        another signature, or to find no room).  Beyond it ``MempoolFull`` is
        raised without looking at the transaction, not even at its
        signature, and it is not remembered as refused.
        """
        if not isinstance(tx, Tx):
            raise ValidationError("not a transaction")
        pool = self._mempool
        if tx.tx_id in pool:
            return
        if pool.was_committed(tx.tx_id):
            raise ValidationError("transaction is already in a block")
        # A rejection is good for the state and, roughly, the time it was made at: all of them go
        # with every block (``Mempool.block_committed``) and when the clock has moved a block interval.
        now = self._roll_checks()
        refused = pool.rejected_by_id(tx.tx_id)  # these very bytes again: not even a signature check
        if refused is not None:
            raise ValidationError(f"rejected recently: {refused}")
        # From here on a transaction costs real work, and the first of it is its signature check.
        # The budget is therefore asked now and not after that check: signed transactions with a
        # signature that is new (and wrong) every time would otherwise each be verified, budget or not.
        if self._check_budget is not None:
            try:
                cost = self._app.tx_cost(tx)
            except ValidationError:
                cost = DEFAULT_TX_COST  # no handler, or no cost: refused below, after a signature check at most
            if self._check_spent and self._check_spent + cost > self._check_budget:
                # Nothing was learnt about the transaction: it is not remembered as refused.
                raise MempoolFull(
                    "this node has validated as many transactions as it may before the next block; "
                    "send it again later"
                )
            self._check_spent += cost  # spent whether the transaction turns out valid or not
        forged = tx.is_signed and not tx.signature_valid()  # shares its content id with the real one
        if not forged:
            if tx.content_id in pool:
                return
            if pool.was_committed(tx):
                raise ValidationError("transaction is already in a block")
            refused = pool.rejected_reason(tx)  # the same statement under another signature
            if refused is not None:
                raise ValidationError(f"rejected recently: {refused}")
        if not pool.has_room_for(tx):
            raise MempoolFull("the mempool is full")
        try:
            self._app.check_tx(tx, time_ms=now)
        except ValidationError as exc:
            pool.remember_reject(tx, str(exc))
            raise
        if not pool.add(tx):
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
