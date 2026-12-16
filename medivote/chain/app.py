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
  handler.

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
one transaction.  (Across blocks only a handler can refuse a replay; see
"Replays" below.)

**A proposal is valid** (``validate_proposal``, what a validator asks before
it votes for a block that is not final yet) when the block is valid and also

* its time is not more than ``params.max_clock_drift_ms`` ahead of the
  validating node's own clock (``now_ms``).  This is a rule for voting only:
  a block that is already final is accepted whatever the local clock says
  (``validate_block``, ``apply_block``), or a node with a slow clock could
  never follow the chain;
* ``header.proposer`` is one of the validators that led a round of this
  height up to the round the block is being voted on in (see below).

Handlers and hooks must be deterministic: no clocks, no randomness, nothing
that depends on the order of a ``set`` or on the machine.  Every honest node
has to compute the same state from the same blocks.  They are trusted code,
but they need not be careful about leaving half-done changes behind.

Replays: nothing here stops a transaction that was valid once from being
valid again.  A handler must make its own transactions invalid the second
time (a nonce, a key image, "this election already exists").

Executing a block is the expensive part of running a node (ballot proofs), so
the state a block leads to is remembered until the next block is applied:
building, validating and then applying the same block executes it once.

**What ``header.proposer`` is.**  It names the validator that *built* the
block: the proposer of the round in which the block was first proposed.  It
is not always the proposer of the round the block is decided in, because a
block that gathered a quorum of prevotes in round ``r`` is proposed again,
unchanged, by the proposers of later rounds (Tendermint's valid value), and
its hash, which covers the header, must stay the same.  What is enforced:

* always (``check_block``): it is a member of the validator set;
* when voting on a proposal for round ``R`` (``validate_proposal`` with
  ``round_=R``): it is the proposer of some round ``0..R`` of this height.
  In round 0 that is exactly the round's proposer; later it is anyone who
  could have built a block that is being carried forward.  An honest
  validator prevotes a block in round ``r`` only under this rule, so a block
  with a quorum of prevotes from round ``r`` satisfies it in every later
  round and the rule never stops an honest re-proposal.

What cannot be enforced: that the named validator really built the block
(a later proposer can name an earlier one; nothing in a block is signed by
its builder), and anything at all about a block that arrives final, with its
commit, where the round it was first proposed in is not known.  So
``header.proposer`` is a claim that more than two thirds of the voting power
accepted as plausible, no more.  Hooks must not treat it as more than a
validator's name: do not pay, punish or authorize by it.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Callable, Optional, Sequence

from ..codec import MAX_SAFE_INT
from ..errors import ChainError, MediVoteError, ValidationError
from .block import Block, check_block, make_block
from .commit import HASH_BYTES, Commit
from .genesis import Genesis
from .state import ReadOnlyState, State
from .tx import Tx, is_tx_type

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
    ) -> None:
        """An application whose committed state is ``state`` after block ``height``.

        With no arguments beyond the genesis document it starts empty at
        height 0.  ``state`` is taken over, not copied: do not use it again.
        For ``height > 0`` give the time of that block; its hash is optional
        and, when known, is checked against the next block.
        """
        if not isinstance(genesis, Genesis):
            raise ChainError("ChainApp needs the genesis document")
        self._genesis = genesis
        self._handlers: dict[str, tuple[TxHandler, bool]] = {}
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

    # -- configuration -----------------------------------------------------------

    def register(self, tx_type: str, handler: TxHandler, *, signed: bool) -> None:
        """Register the handler of one transaction type.

        ``signed=True``: the transaction must carry a valid signature.
        ``signed=False``: it must carry none.  Every node of a chain must
        register the same handlers before it executes anything.
        """
        if not is_tx_type(tx_type):
            raise ValidationError("invalid transaction type")
        if not callable(handler):
            raise ValidationError("a transaction handler must be callable")
        if not isinstance(signed, bool):
            raise ValidationError("signed must be True or False")
        if tx_type in self._handlers:
            raise ValidationError(f"transaction type {tx_type!r} already has a handler")
        self._handlers[tx_type] = (handler, signed)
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
        committed state that is then thrown away.  ``time_ms`` is the block
        time the handler is told; by default the earliest the next block can
        have (one millisecond after the last block).
        """
        checked, handler = self._envelope(tx)
        when = self._last_time_ms + 1 if time_ms is None else time_ms
        if not _is_int(when, 0, MAX_SAFE_INT):
            raise ValidationError("time_ms must be a non-negative integer")
        self._run(handler, self._state.fork(), TxContext(self._genesis, self._height + 1, when, checked, 0))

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
        state = self._state.fork()
        for position, tx in enumerate(block.txs):
            try:
                checked, handler = self._envelope(tx)
                self._run(handler, state, TxContext(self._genesis, header.height, header.time_ms, checked, position))
            except ValidationError as exc:
                raise ChainError(f"transaction {position} is invalid: {exc}") from exc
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

        A candidate that is invalid is left out and appended to ``rejected``
        (if a list is given) so that the caller can drop it from its mempool.
        A candidate that is valid but does not fit (``max_block_bytes``,
        ``max_txs_per_block``), or whose content (``content_id``) is in the
        list twice, is left out without being reported: it may go into a
        later block.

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
        state = self._state.fork()
        chosen: list[Tx] = []
        seen: set[bytes] = set()
        for candidate in candidates:
            if len(chosen) >= params.max_txs_per_block:
                break
            try:
                tx, handler = self._envelope(candidate)
            except ValidationError:
                if rejected is not None and isinstance(candidate, Tx):
                    rejected.append(candidate)
                continue
            if tx.content_id in seen:  # the same statement, perhaps signed again
                continue
            cost = len(tx.encode()) + (1 if chosen else 0)  # and the comma before it
            if cost > room:
                continue
            try:
                self._run(handler, state, TxContext(genesis, height, time_ms, tx, len(chosen)))
            except ValidationError:
                if rejected is not None:
                    rejected.append(tx)
                continue
            chosen.append(tx)
            seen.add(tx.content_id)
            room -= cost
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
        self, block: Block, *, prev_hash: bytes, now_ms: int, round_: Optional[int] = None
    ) -> State:
        """Raise ``ChainError`` unless a validator may vote for ``block`` as the next block.

        Everything ``validate_block`` checks, and the two things that can only
        be judged while a block is being proposed (module docstring, "A
        proposal is valid"): the block time is at most
        ``params.max_clock_drift_ms`` ahead of ``now_ms``, the validating
        node's clock; and, if ``round_`` is given, ``header.proposer`` led one
        of the rounds ``0..round_`` of this height.  The cheap checks come
        first.  Returns what ``validate_block`` returns.
        """
        if not isinstance(block, Block):
            raise ChainError("not a block")
        if not _is_int(now_ms, 0, MAX_SAFE_INT):
            raise ChainError("now_ms must be a non-negative integer of milliseconds")
        if round_ is not None and not _is_int(round_, 0, MAX_SAFE_INT):
            raise ChainError("the round of a proposal is a non-negative integer")
        header = block.header
        self._check_position(header.height, prev_hash)
        if header.time_ms > now_ms + self._genesis.params.max_clock_drift_ms:
            raise ChainError("block time is too far ahead of this node's clock")
        validators = self._genesis.validators
        if header.proposer not in validators:
            raise ChainError("block proposer is not a validator")
        if round_ is not None:
            # Round robin: after one turn of the set every validator has led a round.
            turns = min(round_, len(validators) - 1) + 1
            if all(validators.proposer(header.height, r) != header.proposer for r in range(turns)):
                raise ChainError(
                    f"block proposer did not lead a round of height {header.height} up to round {round_}"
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
