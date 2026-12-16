"""The transaction execution framework: what turns blocks into state.

``ChainApp`` owns the committed state and knows how to run transactions
against it.  It knows nothing about elections: each transaction type is a
handler registered by the layer above, and the rules here are the same for
all of them.

**A transaction is valid** when all of this holds, in this order:

* it is for this chain and no larger than ``params.max_tx_bytes``;
* its type has a registered handler;
* a type registered with ``signed=True`` carries a valid signature (who may
  sign is for the handler to decide); a type registered with ``signed=False``
  carries no signer at all (it authenticates itself, as a ballot does with
  its ring signature);
* the handler accepts it.  The handler runs on a fork of the state and may
  change it freely; the fork is kept only if the handler returns.  It rejects
  by raising ``ValidationError``.  Anything else it raises (except
  ``KeyboardInterrupt`` and ``SystemExit``, which are never caught) also
  makes the transaction invalid, and is logged, because that is a bug in the
  handler;
* no transaction with the same ``content_id`` is in one of the last
  ``replay_window`` blocks (see "Replays" below).

**A block is valid** when it is the next height, ``block.check_block`` passes
against the previous block (which includes a time later than the previous
block's), no two of its transactions have the same ``content_id``, *every*
transaction in it is valid in order, the end-of-block hooks succeed and
``header.state_root`` is the root of the state after all of that.
``build_block`` builds such a block from candidates, leaving out the ones
that fail.

"The same transaction twice" is judged by ``Tx.content_id``, not ``tx_id``:
``check_block`` compares ``tx_id``, which covers the signature, so it lets a
statement and a copy its signer signed again into one block.  Here they are
one transaction, inside a block and across the blocks of the replay window.

**A proposal is valid** (``validate_proposal``, what a validator asks before
it votes for a block that is not final yet) when the block is valid and also

* its time is not more than ``params.max_clock_drift_ms`` ahead of the
  validating node's own clock (``now_ms``).  This is a rule for voting only:
  a block that is already final is accepted whatever the local clock says
  (``validate_block``, ``apply_block``), or a node with a slow clock could
  never follow the chain;
* ``header.proposer`` is the proposer the validator set assigns to this
  height and the round the block was first proposed in: for a block that is
  new in the round it is voted on in, exactly that round's proposer (see
  "What ``header.proposer`` is" below).

Handlers and hooks must be deterministic: no clocks, no randomness, nothing
that depends on the order of a ``set`` or on the machine.  Every honest node
has to compute the same state from the same blocks.  They are trusted code,
but they need not be careful about leaving half-done changes behind.

**Replays.**  The application remembers the ``content_id`` of every
transaction in the last ``replay_window`` blocks it applied (by default
``DEFAULT_REPLAY_WINDOW_BLOCKS``) and refuses a transaction with one of them
everywhere: in ``check_tx``, when a proposal or a block is validated, when a
block is built (the candidate is reported as rejected) and when a block is
applied.  (A handler is asked before the window, so a handler that refuses
the replay itself is the one whose reason is reported.)  The rule, exactly: *block ``h`` is invalid if one of its
transactions has the ``content_id`` of a transaction in a block
``h - replay_window .. h - 1``.*  Because the id leaves the signature out, a
copy that its signer signed again is refused like the original.

* The memory is bounded and pruned by that rule alone: the ids of at most
  ``replay_window`` blocks, so at most ``replay_window *
  params.max_txs_per_block`` ids of 32 bytes; when block ``h`` is applied the
  ids of block ``h - replay_window`` are forgotten.
* It is a rule about blocks, so **every node of a chain must use the same
  ``replay_window``**, like the same handlers; and a node must know the
  window to judge like the others.  ``apply_block`` records what it executes.
  An application that is given its state from outside (``restore``, or the
  constructor above height 0) starts with an empty window and must be told
  what the last blocks contained with ``note_committed``; ``ChainDriver``
  does that from the block store.  Until it is told it refuses less than
  other nodes, never more.
* It is a window, not a ledger: after ``replay_window`` blocks the
  application no longer knows a transaction.  A handler must still make its
  own transactions invalid the second time (a nonce, a key image, "this
  election already exists"); the window is the net under that, and what
  makes a re-signed copy of a recent transaction worthless.
* ``replay_window=0`` switches the rule off.

Executing a block is the expensive part of running a node (ballot proofs), so
the state a block leads to is remembered until the next block is applied:
building, validating and then applying the same block executes it once.

**Work.**  Size does not bound that expense: a ballot with a large ring is a
few kilobytes and takes about half a second to check, and a block full of
them would take longer than the consensus timeouts, so that no validator
could vote for it in time.  Every transaction type therefore has a *cost*
(``register(..., cost=...)``: a positive integer, or a function of the
transaction that returns one; 1 if nothing is said), and the rule, exactly,
is: *a block is invalid if the costs of its transactions add up to more than
``params.block_cost_limit``* (the genesis document's ``max_block_cost``, or
``max_txs_per_block`` where it sets none).

* A unit is meant as about a millisecond of checking on one core: what one
  signature check and a small change to the state take.  The cost is what a
  transaction *may* cost to check, valid or not, and is known before any of
  it is checked: a cost function must not verify anything itself, must be
  deterministic, and must give the same number on every node (it is part of
  the rules of the chain, like the handlers).
* The limit is checked before a single transaction of a block is executed
  (``validate_block``, ``validate_proposal``, ``apply_block``), so a block
  over the limit costs a validator next to nothing to refuse.
  ``build_block`` passes over a candidate that no longer fits, as it does
  for bytes, and ``check_tx`` refuses a transaction that costs more than a
  whole block may, which could never be included.
* A cost function that raises, or returns anything but an integer of at
  least 1, makes the transaction invalid (and is logged: it is a bug).

**What ``header.proposer`` is.**  It names the validator that *built* the
block: the proposer of the round in which the block was first proposed.  It
is not always the proposer of the round the block is decided in, because a
block that gathered a quorum of prevotes in round ``r`` is proposed again,
unchanged, by the proposers of later rounds (Tendermint's valid value), and
its hash, which covers the header, must stay the same.  What is enforced:

* always (``check_block``): it is a member of the validator set;
* when voting on a proposal for round ``R`` that is **new** in that round
  (``validate_proposal`` with ``round_=R, valid_round=-1``; a proposal says
  so itself, and its signature covers it): it is **exactly the proposer the
  validator set assigns to this height and round ``R``**.  A block that
  names anybody else is refused;
* when voting on a proposal for round ``R`` that is **carried forward** from
  round ``vr < R`` (``valid_round=vr``; the consensus core votes for it only
  with a quorum of prevotes for this very block from round ``vr``): it is
  the proposer of one of the rounds ``0..vr``.  Requiring the proposer of
  ``R`` here would be wrong and would stop the chain: validators locked on
  the block could never vote for it again;
* when the caller cannot say which of the two it is (``valid_round=None``:
  a proposal read back from the write-ahead log, or the node's own): the
  proposer of one of the rounds ``0..R``, which both cases imply.

By induction over the rounds, a block that honest validators vote for names
the validator that proposed it, with its signature, as new in some round of
this height.  What cannot be enforced: anything about a block that arrives
final, with its commit, where the round it was first proposed in is not
known (it was accepted by more than two thirds of the voting power, under
these rules if at least one of them was honest).  Hooks should still not
pay, punish or authorize by ``header.proposer`` alone.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Callable, Iterable, Optional, Sequence, Union

from ..codec import MAX_SAFE_INT
from ..errors import ChainError, MediVoteError, ValidationError
from .block import Block, check_block, make_block
from .commit import HASH_BYTES, Commit
from .genesis import MAX_BLOCK_COST_LIMIT, Genesis
from .state import ReadOnlyState, State
from .tx import Tx, is_tx_type

DEFAULT_REPLAY_WINDOW_BLOCKS = 128
MAX_REPLAY_WINDOW_BLOCKS = 65_536

_LOG = logging.getLogger(__name__)
_REMEMBERED_BLOCKS = 8


@dataclass(frozen=True)
class TxContext:
    """What a transaction handler is told about where the transaction is being executed.

    ``position`` is the transaction's index in its block.  When a transaction
    is only being checked for the mempool the height is the next one, the
    time is an estimate of the next block's and the position is 0.
    """

    genesis: Genesis
    height: int
    time_ms: int
    tx: Tx
    position: int


@dataclass(frozen=True)
class BlockContext:
    """What an end-of-block hook is told about the block that has just been executed."""

    genesis: Genesis
    height: int
    time_ms: int
    proposer: bytes


TxHandler = Callable[[State, TxContext], None]
EndBlockHook = Callable[[State, BlockContext], None]
TxCost = Union[int, Callable[[Tx], int]]

DEFAULT_TX_COST = 1


def _is_int(value: object, low: int, high: int) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


class ChainApp:
    """The state machine of one chain.  See the module docstring."""

    def __init__(
        self,
        genesis: Genesis,
        state: Optional[State] = None,
        height: int = 0,
        last_time_ms: Optional[int] = None,
        *,
        last_block_hash: Optional[bytes] = None,
        replay_window: int = DEFAULT_REPLAY_WINDOW_BLOCKS,
    ) -> None:
        """An application whose committed state is ``state`` after block ``height``.

        With no arguments beyond the genesis document it starts empty at
        height 0.  ``state`` is taken over, not copied: do not use it again.
        For ``height > 0`` give the time of that block; its hash is optional
        and, when known, is checked against the next block.
        ``replay_window`` is the number of blocks whose transactions are
        remembered and refused a second time (module docstring, "Replays");
        every node of a chain must use the same number.
        """
        if not isinstance(genesis, Genesis):
            raise ChainError("ChainApp needs the genesis document")
        if not _is_int(replay_window, 0, MAX_REPLAY_WINDOW_BLOCKS):
            raise ChainError(f"replay_window must be between 0 and {MAX_REPLAY_WINDOW_BLOCKS}")
        self._replay_window = replay_window
        self._recent: dict[bytes, int] = {}  # content id -> height of the block that holds it
        self._recent_blocks: dict[int, tuple[bytes, ...]] = {}  # height -> the content ids of that block
        self._genesis = genesis
        self._handlers: dict[str, tuple[TxHandler, bool]] = {}
        self._costs: dict[str, TxCost] = {}  # tx type -> what one costs, where it is not 1
        self._hooks: list[EndBlockHook] = []
        # block hash -> (encoding, version of the committed state, state after, its version)
        self._executed: dict[bytes, tuple[bytes, int, State, int]] = {}
        self._state = State()
        self._height = 0
        self._last_time_ms = genesis.genesis_time_ms
        self._tip: Optional[bytes] = genesis.hash()
        if not _is_int(height, 0, MAX_SAFE_INT):
            raise ChainError("height must be a non-negative integer")
        if height == 0:
            if last_time_ms is not None and last_time_ms != genesis.genesis_time_ms:
                raise ChainError("at height 0 the last time is the genesis time")
            if last_block_hash is not None and last_block_hash != genesis.hash():
                raise ChainError("at height 0 the last block hash is the genesis hash")
            if state is not None:
                self._state = self._own(state)
        else:
            if state is None or last_time_ms is None:
                raise ChainError("a state and the time of its block are needed above height 0")
            self.restore(state, height=height, last_time_ms=last_time_ms, last_block_hash=last_block_hash)

    @staticmethod
    def _own(state: object) -> State:
        if not isinstance(state, State) or state.is_fork:
            raise ChainError("the committed state must be a State that is not a fork")
        return state

    def restore(
        self, state: State, *, height: int, last_time_ms: int, last_block_hash: Optional[bytes] = None
    ) -> None:
        """Replace the committed state with ``state``, the state after block ``height``.

        The caller vouches for the state (the driver compares its root with a
        stored block header first).  ``state`` is taken over, not copied.
        """
        owned = self._own(state)
        if not _is_int(height, 1, MAX_SAFE_INT):
            raise ChainError("a restored state belongs to a height of at least 1")
        if not _is_int(last_time_ms, self._genesis.genesis_time_ms + 1, MAX_SAFE_INT):
            raise ChainError("the time of a block is after the genesis time")
        if last_block_hash is not None and (
            not isinstance(last_block_hash, bytes) or len(last_block_hash) != HASH_BYTES
        ):
            raise ChainError("a block hash is 32 bytes")
        self._state = owned
        self._height = height
        self._last_time_ms = last_time_ms
        self._tip = last_block_hash
        self._executed.clear()
        self._recent.clear()  # the history of another state; see note_committed
        self._recent_blocks.clear()

    # -- the replay window ---------------------------------------------------------

    @property
    def replay_window(self) -> int:
        """Number of blocks whose transactions are refused a second time (0: none)."""
        return self._replay_window

    def committed_height(self, tx: Union[Tx, bytes]) -> Optional[int]:
        """Height of the block, among the last ``replay_window``, that holds a transaction
        with this content (a ``Tx`` or a ``content_id``); ``None`` if none does."""
        content_id = tx.content_id if isinstance(tx, Tx) else tx
        return self._recent.get(content_id) if isinstance(content_id, bytes) else None

    def _record_block(self, height: int, content_ids: tuple[bytes, ...]) -> None:
        for content_id in self._recent_blocks.pop(height, ()):
            if self._recent.get(content_id) == height:
                del self._recent[content_id]
        if self._replay_window and content_ids:
            self._recent_blocks[height] = content_ids
            for content_id in content_ids:
                self._recent[content_id] = height
        # The window of the next block is ``replay_window`` blocks: forget what is older.
        horizon = self._height - self._replay_window
        for old in [h for h in self._recent_blocks if h <= horizon]:
            for content_id in self._recent_blocks.pop(old):
                if self._recent.get(content_id) == old:
                    del self._recent[content_id]

    def note_committed(self, height: int, content_ids: Iterable[bytes]) -> None:
        """Tell the application which transactions block ``height`` contained.

        For blocks it did not execute itself: after ``restore`` (or
        construction above height 0) call this for each of the last
        ``replay_window`` blocks up to ``height``, in any order.  A block
        older than the window is ignored; one the application has not
        reached raises ``ChainError``, as does anything that is not a
        32-byte id.  Blocks applied with ``apply_block`` need no call.
        """
        if not _is_int(height, 1, MAX_SAFE_INT) or height > self._height:
            raise ChainError(f"block {height!r} is not one the application has reached")
        ids = tuple(content_ids)
        if len(ids) > self._genesis.params.max_txs_per_block:
            raise ChainError("more content ids than a block has transactions")
        for content_id in ids:
            if not isinstance(content_id, bytes) or len(content_id) != HASH_BYTES:
                raise ChainError("a content id is 32 bytes")
        if height <= self._height - self._replay_window:
            return
        self._record_block(height, ids)
        self._executed.clear()

    # -- configuration -----------------------------------------------------------

    def register(self, tx_type: str, handler: TxHandler, *, signed: bool, cost: TxCost = DEFAULT_TX_COST) -> None:
        """Register the handler of one transaction type.

        ``signed=True``: the transaction must carry a valid signature.
        ``signed=False``: it must carry none.  ``cost`` is what one such
        transaction counts towards the work limit of its block (module
        docstring, "Work"): an integer of at least 1, or a function that is
        given the transaction and returns one (for a type whose work depends
        on its content, as a ballot's does on the size of its ring).  Every
        node of a chain must register the same handlers with the same costs
        before it executes anything.
        """
        if not is_tx_type(tx_type):
            raise ValidationError("invalid transaction type")
        if not callable(handler):
            raise ValidationError("a transaction handler must be callable")
        if not isinstance(signed, bool):
            raise ValidationError("signed must be True or False")
        if not callable(cost) and not _is_int(cost, 1, MAX_BLOCK_COST_LIMIT):
            raise ValidationError(
                f"cost must be an integer between 1 and {MAX_BLOCK_COST_LIMIT}, or a function of the transaction"
            )
        if tx_type in self._handlers:
            raise ValidationError(f"transaction type {tx_type!r} already has a handler")
        self._handlers[tx_type] = (handler, signed)
        if callable(cost) or cost != DEFAULT_TX_COST:
            self._costs[tx_type] = cost
        self._executed.clear()

    def on_end_block(self, hook: EndBlockHook) -> None:
        """Add a hook that runs after the transactions of every block, in the order added."""
        if not callable(hook):
            raise ValidationError("an end-of-block hook must be callable")
        self._hooks.append(hook)
        self._executed.clear()

    # -- read-only views -----------------------------------------------------------

    @property
    def genesis(self) -> Genesis:
        return self._genesis

    @property
    def height(self) -> int:
        """Height of the last applied block; 0 before the first."""
        return self._height

    @property
    def last_time_ms(self) -> int:
        """Time of the last applied block; the genesis time before the first."""
        return self._last_time_ms

    @property
    def last_block_hash(self) -> Optional[bytes]:
        """Hash of the last applied block, if known (the genesis hash at height 0)."""
        return self._tip

    @property
    def state_root(self) -> bytes:
        """Root of the committed state."""
        return self._state.root()

    @property
    def state(self) -> ReadOnlyState:
        """The committed state, for reading."""
        return ReadOnlyState(self._state)

    @property
    def tx_types(self) -> tuple[str, ...]:
        return tuple(sorted(self._handlers))

    # -- work --------------------------------------------------------------------------

    @property
    def max_block_cost(self) -> int:
        """The most the transactions of one block may cost together (``params.block_cost_limit``)."""
        return self._genesis.params.block_cost_limit

    def tx_cost(self, tx: Tx) -> int:
        """What ``tx`` counts towards the work limit of a block: the cost its type was registered with.

        Nothing about the transaction is verified.  Raises ``ValidationError``
        for a type without a handler and for a cost function that fails or
        returns something that is not an integer of at least 1.
        """
        if not isinstance(tx, Tx):
            raise ValidationError("not a transaction")
        if tx.type not in self._handlers:
            raise ValidationError(f"unknown transaction type {tx.type!r}")
        cost = self._costs.get(tx.type, DEFAULT_TX_COST)
        if callable(cost):
            try:
                cost = cost(tx)
            except Exception as exc:  # a bug in a cost function must not take the node down
                _LOG.warning("the cost function for %r transactions failed", tx.type, exc_info=True)
                raise ValidationError(f"transaction cost could not be worked out ({type(exc).__name__})") from exc
            if not _is_int(cost, 1, MAX_SAFE_INT):
                _LOG.warning("the cost function for %r transactions returned %r", tx.type, cost)
                raise ValidationError("transaction cost could not be worked out (not a positive integer)")
        return cost

    def block_cost(self, txs: Iterable[Tx]) -> int:
        """The sum of ``tx_cost`` over ``txs``.  Raises ``ValidationError`` like ``tx_cost``."""
        return sum(self.tx_cost(tx) for tx in txs)

    # -- transactions ----------------------------------------------------------------

    def _envelope(self, tx: object) -> tuple[Tx, TxHandler]:
        """Everything that can be said about a transaction without running its handler."""
        if not isinstance(tx, Tx):
            raise ValidationError("not a transaction")
        if tx.chain_id != self._genesis.chain_id:
            raise ValidationError(f"transaction is for chain {tx.chain_id!r}")
        if len(tx.encode()) > self._genesis.params.max_tx_bytes:
            raise ValidationError("transaction is larger than max_tx_bytes")
        entry = self._handlers.get(tx.type)
        if entry is None:
            raise ValidationError(f"unknown transaction type {tx.type!r}")
        handler, signed = entry
        if signed:
            if not tx.is_signed:
                raise ValidationError(f"a {tx.type} transaction must be signed")
            if not tx.signature_valid():
                raise ValidationError("transaction signature is invalid")
        elif tx.is_signed:
            raise ValidationError(f"a {tx.type} transaction must not be signed")
        return tx, handler

    @staticmethod
    def _run(handler: TxHandler, state: State, context: TxContext) -> None:
        """Run ``handler`` on a fork of ``state``; keep the fork's changes only if it returns."""
        fork = state.fork()
        try:
            handler(fork, context)
        except ValidationError:
            raise
        except MediVoteError as exc:
            raise ValidationError(f"transaction rejected: {exc}") from exc
        except Exception as exc:  # a bug in a handler must not take the node down
            _LOG.warning("handler for %r transactions failed", context.tx.type, exc_info=True)
            raise ValidationError(f"transaction handler failed ({type(exc).__name__})") from exc
        fork.commit_into_parent()

    def _run_hooks(self, state: State, context: BlockContext) -> None:
        for hook in self._hooks:
            try:
                hook(state, context)
            except MediVoteError as exc:
                raise ChainError(f"end-of-block hook rejected the block: {exc}") from exc
            except Exception as exc:
                _LOG.warning("end-of-block hook failed at height %d", context.height, exc_info=True)
                raise ChainError(f"end-of-block hook failed ({type(exc).__name__})") from exc

    def check_tx(self, tx: Tx, *, time_ms: Optional[int] = None) -> None:
        """Raise ``ValidationError`` unless ``tx`` would be valid as the next transaction executed.

        Runs the whole validation, handler included, on a fork of the
        committed state that is then thrown away.  A transaction whose content
        is in one of the last ``replay_window`` blocks is refused whatever its
        signature and whatever its handler says (the handler is asked first,
        so that a handler which refuses the replay itself gives its reason).  ``time_ms`` is the block
        time the handler is told; by default the earliest the next block can
        have (one millisecond after the last block).
        """
        checked, handler = self._envelope(tx)
        when = self._last_time_ms + 1 if time_ms is None else time_ms
        if not _is_int(when, 0, MAX_SAFE_INT):
            raise ValidationError("time_ms must be a non-negative integer")
        cost = self.tx_cost(checked)  # before the handler: this is the cheap check
        if cost > self.max_block_cost:
            raise ValidationError(
                f"transaction costs {cost}, more than a whole block may ({self.max_block_cost})"
            )
        self._run(handler, self._state.fork(), TxContext(self._genesis, self._height + 1, when, checked, 0))
        earlier = self._recent.get(checked.content_id)
        if earlier is not None:
            raise ValidationError(f"transaction is already in a block (block {earlier})")

    # -- blocks ------------------------------------------------------------------------

    def _remember(self, block: Block, state: State) -> None:
        while len(self._executed) >= _REMEMBERED_BLOCKS:
            del self._executed[next(iter(self._executed))]
        self._executed[block.hash()] = (block.encode(), self._state.version, state, state.version)

    def _recall(self, block: Block, prev_hash: bytes) -> Optional[State]:
        """The state after ``block`` if exactly this block was executed on the current state."""
        found = self._executed.get(block.hash())
        if found is None:
            return None
        encoded, base_version, state, version = found
        if (
            encoded != block.encode()  # same header hash, another body
            or prev_hash != block.header.prev_hash
            or base_version != self._state.version
            or version != state.version  # someone wrote to it
        ):
            return None
        return state

    def _check_position(self, height: object, prev_hash: object) -> None:
        if height != self._height + 1 or isinstance(height, bool):
            raise ChainError(f"the next block has height {self._height + 1}, not {height!r}")
        if self._tip is not None and prev_hash != self._tip:
            raise ChainError("block does not extend the last applied block")

    def _execute(self, block: object, prev_hash: bytes) -> State:
        """Validate ``block`` completely and return the state it leads to (a fork nobody else holds)."""
        if not isinstance(block, Block):
            raise ChainError("not a block")
        known = self._recall(block, prev_hash)
        if known is not None:
            return known
        header = block.header
        self._check_position(header.height, prev_hash)
        check_block(block, genesis=self._genesis, prev_hash=prev_hash, prev_time_ms=self._last_time_ms)
        contents: dict[bytes, int] = {}
        for position, tx in enumerate(block.txs):
            first = contents.setdefault(tx.content_id, position)
            if first != position:  # check_block compares tx ids: a re-signed copy gets past it
                raise ChainError(
                    f"transaction {position} is invalid: it has the same content as transaction {first}"
                )
        # The work limit, before any work: a block over it must be cheap to refuse.
        work, limit = 0, self.max_block_cost
        for position, tx in enumerate(block.txs):
            try:
                work += self.tx_cost(tx)
            except ValidationError as exc:
                raise ChainError(f"transaction {position} is invalid: {exc}") from exc
            if work > limit:
                raise ChainError(
                    f"block costs more than max_block_cost allows ({limit}): "
                    f"its first {position + 1} transactions cost {work}"
                )
        state = self._state.fork()
        for position, tx in enumerate(block.txs):
            try:
                checked, handler = self._envelope(tx)
                self._run(handler, state, TxContext(self._genesis, header.height, header.time_ms, checked, position))
            except ValidationError as exc:
                raise ChainError(f"transaction {position} is invalid: {exc}") from exc
            earlier = self._recent.get(tx.content_id)
            if earlier is not None:  # a replay, under whatever signature, that its handler let pass
                raise ChainError(
                    f"transaction {position} is invalid: its content is already in block {earlier}"
                )
        self._run_hooks(state, BlockContext(self._genesis, header.height, header.time_ms, header.proposer))
        if state.root() != header.state_root:
            raise ChainError("state_root does not match the state after executing the block")
        self._remember(block, state)
        return state

    def build_block(
        self,
        *,
        height: int,
        time_ms: int,
        prev_hash: bytes,
        proposer: bytes,
        last_commit: Optional[Commit],
        candidates: Sequence[Tx],
        rejected: Optional[list[Tx]] = None,
    ) -> Block:
        """Build the next block from ``candidates``, in order, leaving out what does not belong.

        A candidate that is invalid (which includes one whose content is in a
        block of the replay window) is left out and appended to ``rejected``
        (if a list is given) so that the caller can drop it from its mempool.
        A candidate that is valid but does not fit (``max_block_bytes``,
        ``max_txs_per_block``, or the work limit ``max_block_cost`` with what
        was chosen before it), or whose content (``content_id``) is in the
        list twice, is left out without being reported: it may go into a
        later block.  Whether it fits is asked before its handler runs, so
        the candidates that are left out cost next to nothing.  A candidate
        that costs more than a whole block may is reported as rejected.

        Building is bounded like validating: a candidate whose handler
        refuses it has cost its work all the same, and once the refused ones
        have cost a block's worth together no further candidate is tried
        (the block is built from what was chosen; the rest wait).  So a
        proposer whose mempool is full of transactions that went stale
        spends at most about twice the limit, reports the stale ones it
        tried, and gets through the rest block by block.

        Raises ``ChainError`` if no valid block can be built from the
        arguments (wrong height, a time that is not after the last block, a
        bad last commit, a failing end-of-block hook).
        """
        self._check_position(height, prev_hash)
        genesis = self._genesis
        params = genesis.params

        def assemble(txs: Sequence[Tx], state_root: bytes) -> Block:
            return make_block(
                chain_id=genesis.chain_id,
                height=height,
                time_ms=time_ms,
                prev_hash=prev_hash,
                txs=txs,
                state_root=state_root,
                validators_hash=genesis.validators_hash,
                proposer=proposer,
                last_commit=last_commit,
            )

        # Everything but the transactions has the same size whatever they are.
        room = params.max_block_bytes - len(assemble((), bytes(HASH_BYTES)).encode())
        work_left = limit = self.max_block_cost
        wasted = 0  # what the candidates cost whose handlers ran and refused them
        state = self._state.fork()
        chosen: list[Tx] = []
        seen: set[bytes] = set()
        for candidate in candidates:
            if len(chosen) >= params.max_txs_per_block or work_left < DEFAULT_TX_COST or wasted >= limit:
                break
            try:
                tx, handler = self._envelope(candidate)
                work = self.tx_cost(tx)
                if work > limit:
                    raise ValidationError("transaction costs more than a whole block may")
            except ValidationError:
                if rejected is not None and isinstance(candidate, Tx):
                    rejected.append(candidate)
                continue
            if tx.content_id in seen:  # the same statement, perhaps signed again
                continue
            if tx.content_id in self._recent:  # it is in a recent block: a replay
                if rejected is not None:
                    rejected.append(tx)
                continue
            size = len(tx.encode()) + (1 if chosen else 0)  # and the comma before it
            if size > room or work > work_left:
                continue
            try:
                self._run(handler, state, TxContext(genesis, height, time_ms, tx, len(chosen)))
            except ValidationError:
                wasted += work
                if rejected is not None:
                    rejected.append(tx)
                continue
            chosen.append(tx)
            seen.add(tx.content_id)
            room -= size
            work_left -= work
        self._run_hooks(state, BlockContext(genesis, height, time_ms, proposer))
        block = assemble(chosen, state.root())
        # Never hand out a block this node would refuse to vote for.
        check_block(block, genesis=genesis, prev_hash=prev_hash, prev_time_ms=self._last_time_ms)
        self._remember(block, state)
        return block

    def validate_block(self, block: Block, *, prev_hash: bytes) -> State:
        """Raise ``ChainError`` unless ``block`` is a valid next block after ``prev_hash``.

        Returns the state after the block, as a fork: the committed state is
        not changed, and what the caller does to the returned state affects
        nothing else.  It is good until the next block is applied.
        """
        return self._execute(block, prev_hash).fork()

    def validate_proposal(
        self,
        block: Block,
        *,
        prev_hash: bytes,
        now_ms: int,
        round_: Optional[int] = None,
        valid_round: Optional[int] = None,
    ) -> State:
        """Raise ``ChainError`` unless a validator may vote for ``block`` as the next block.

        Everything ``validate_block`` checks, and the two things that can only
        be judged while a block is being proposed (module docstring, "A
        proposal is valid"): the block time is at most
        ``params.max_clock_drift_ms`` ahead of ``now_ms``, the validating
        node's clock; and, if ``round_`` (the round of the proposal) is given,
        ``header.proposer`` is the proposer of that round for a proposal with
        ``valid_round=-1``, of one of the rounds ``0..valid_round`` for one
        carried forward from ``valid_round``, and of one of the rounds
        ``0..round_`` if ``valid_round`` is not given.  The cheap checks come
        first.  Returns what ``validate_block`` returns.
        """
        if not isinstance(block, Block):
            raise ChainError("not a block")
        if not _is_int(now_ms, 0, MAX_SAFE_INT):
            raise ChainError("now_ms must be a non-negative integer of milliseconds")
        if round_ is not None and not _is_int(round_, 0, MAX_SAFE_INT):
            raise ChainError("the round of a proposal is a non-negative integer")
        if valid_round is not None and (round_ is None or not _is_int(valid_round, -1, round_ - 1)):
            raise ChainError("valid_round is -1 or a round before the round of the proposal")
        header = block.header
        self._check_position(header.height, prev_hash)
        if header.time_ms > now_ms + self._genesis.params.max_clock_drift_ms:
            raise ChainError("block time is too far ahead of this node's clock")
        validators = self._genesis.validators
        if header.proposer not in validators:
            raise ChainError("block proposer is not a validator")
        if round_ is not None and valid_round == -1:
            if validators.proposer(header.height, round_) != header.proposer:
                raise ChainError(
                    f"block proposer is not the proposer of height {header.height} round {round_}"
                )
        elif round_ is not None:
            last = round_ if valid_round is None else valid_round
            # Round robin: after one turn of the set every validator has led a round.
            turns = min(last, len(validators) - 1) + 1
            if all(validators.proposer(header.height, r) != header.proposer for r in range(turns)):
                raise ChainError(
                    f"block proposer did not lead a round of height {header.height} up to round {last}"
                )
        return self._execute(block, prev_hash).fork()

    def apply_block(self, block: Block) -> None:
        """Execute ``block`` and make the result the committed state.

        The block is validated in full, exactly as in ``validate_block``,
        against the previous block it names.  That it is *final* (carries a
        commit) is the caller's business: the block store checks it.
        """
        if not isinstance(block, Block):
            raise ChainError("not a block")
        state = self._execute(block, block.header.prev_hash)
        state.commit_into_parent()
        self._height = block.header.height
        self._last_time_ms = block.header.time_ms
        self._tip = block.hash()
        self._executed.clear()
        self._record_block(self._height, tuple(tx.content_id for tx in block.txs))
