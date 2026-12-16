"""The mempool: transactions that passed ``ChainApp.check_tx`` and wait for a block.

A plain first-in, first-out pool with two limits (number of transactions and
total encoded bytes).  It does not validate anything: the caller runs
``check_tx`` first.

**What "the same transaction" means here.**  A transaction has two ids (see
``chain/tx.py``): ``tx_id`` names its bytes, signature included, and
``content_id`` names what it says and who says it.  The holder of a key can
sign one content again and get a second ``tx_id``, so everything in this
module that means "this was already said" is keyed on the **content id**: the
pool holds one transaction per content, and the memory of what was recently
put into blocks refuses every signature of a committed content.  The methods
that take an id accept either one (and, where it says so, the transaction
itself), so callers that pass ``tx.tx_id`` keep working.  This is still
hygiene and not replay protection: the memory is bounded, and stopping a
replay for good is the job of the transaction's handler.

**Stale transactions.**  A transaction can go stale while it waits (the state
moves on).  Three things keep stale ones from sitting here for ever:

* a proposer that builds a block reports what failed, and the caller removes
  those;
* after every block the caller re-validates a bounded number of the pending
  transactions, least recently checked first (``due_for_recheck`` and
  ``mark_checked``; ``ChainDriver`` does this), and removes what fails;
* a transaction that has waited through ``max_age_blocks`` blocks is dropped
  by ``block_committed`` whatever its state.  It is not remembered as bad and
  may be submitted again.

**Rejections.**  ``remember_reject`` keeps a bounded memory of transactions
that were refused, so that refusing them again costs a dictionary lookup
instead of a signature check and a handler run.  A rejection says something
about the state it was made against: the caller forgets all of them when a
block is committed (``block_committed`` does).  The memory is keyed on the
content id *only for a transaction whose envelope is authentic* (unsigned, or
signed with a valid signature).  A transaction with a bad signature is
remembered by its ``tx_id``: its content id is that of the real transaction
it imitates, and nobody must be able to get somebody else's transaction
refused by submitting a forgery of it first.  The ``tx_id`` of every refused
transaction is remembered as well, so that the very same bytes are recognised
(``rejected_by_id``) without even checking their signature again.

Not thread safe.
"""

from __future__ import annotations

from typing import Callable, Iterable, Optional, Union

from ..errors import ValidationError
from .tx import Tx

DEFAULT_MAX_TXS = 5000
DEFAULT_MAX_BYTES = 64 << 20
DEFAULT_MAX_REMEMBERED = 100_000
DEFAULT_MAX_REJECTS = 20_000
DEFAULT_MAX_AGE_BLOCKS = 1000
MAX_REJECT_REASON_CHARS = 200

TxOrId = Union[bytes, Tx]


class MempoolFull(ValidationError):
    """The transaction is fine but the pool has no room for it now."""


def _positive(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer")
    return value


class Mempool:
    """Pending transactions, oldest first.  See the module docstring."""

    def __init__(
        self,
        *,
        max_txs: int = DEFAULT_MAX_TXS,
        max_bytes: int = DEFAULT_MAX_BYTES,
        max_remembered: int = DEFAULT_MAX_REMEMBERED,
        max_rejects: int = DEFAULT_MAX_REJECTS,
        max_age_blocks: Optional[int] = DEFAULT_MAX_AGE_BLOCKS,
    ) -> None:
        """``max_remembered`` bounds the memory of committed transactions and
        ``max_rejects`` that of rejected ones.  ``max_age_blocks`` is the number
        of blocks a transaction may wait before it is dropped; ``None``: for ever."""
        self._max_txs = _positive(max_txs, "max_txs")
        self._max_bytes = _positive(max_bytes, "max_bytes")
        self._max_remembered = _positive(max_remembered, "max_remembered")
        self._max_rejects = _positive(max_rejects, "max_rejects")
        self._max_age = None if max_age_blocks is None else _positive(max_age_blocks, "max_age_blocks")
        self._txs: dict[bytes, Tx] = {}  # content id -> transaction; insertion order is arrival order
        self._by_tx_id: dict[bytes, bytes] = {}  # tx id -> content id, for what is pending
        self._arrived: dict[bytes, int] = {}  # content id -> the block count when it was added
        self._checked: dict[bytes, int] = {}  # content id -> the block count when it was last validated
        self._bytes = 0
        self._blocks = 0  # blocks committed since this pool was made
        # content id -> tx id (None if unknown), an ordered set, oldest first.  An id given to
        # mark_committed for a transaction this pool never saw is kept as it is (it may be either kind).
        self._committed: dict[bytes, Optional[bytes]] = {}
        self._committed_tx_ids: dict[bytes, bytes] = {}  # tx id -> its key in _committed
        # reject key -> (reason, tx id of the transaction that was refused), oldest first
        self._rejects: dict[bytes, tuple[str, bytes]] = {}
        self._rejected_tx_ids: dict[bytes, bytes] = {}  # that tx id -> its reject key

    # -- queries -----------------------------------------------------------------

    def __len__(self) -> int:
        return len(self._txs)

    def _pending_key(self, item: object) -> Optional[bytes]:
        """The content id under which ``item`` (a transaction, or either of its ids) is pending."""
        if isinstance(item, Tx):
            return item.content_id if item.content_id in self._txs else None
        if not isinstance(item, bytes):
            return None
        if item in self._txs:
            return item
        return self._by_tx_id.get(item)

    def __contains__(self, tx_id: object) -> bool:
        """True iff a pending transaction has this ``tx_id`` or this ``content_id``.

        Given a ``Tx``: iff a transaction with the same content is pending.
        """
        return self._pending_key(tx_id) is not None

    def get(self, tx_id: TxOrId) -> Optional[Tx]:
        """The pending transaction with this ``tx_id`` or ``content_id``, or ``None``."""
        key = self._pending_key(tx_id)
        return None if key is None else self._txs[key]

    @property
    def total_bytes(self) -> int:
        """Sum of the encoded sizes of the pending transactions."""
        return self._bytes

    @property
    def blocks_seen(self) -> int:
        """How many times ``block_committed`` was called: the clock transactions age by."""
        return self._blocks

    def was_committed(self, tx_id: object) -> bool:
        """True iff this id (``tx_id`` or ``content_id``) is among the recently committed
        ones this pool remembers.  Given a ``Tx``: iff its *content* is, whatever its signature."""
        if isinstance(tx_id, Tx):
            return tx_id.content_id in self._committed or tx_id.tx_id in self._committed
        if not isinstance(tx_id, bytes):
            return False
        return tx_id in self._committed or tx_id in self._committed_tx_ids

    def has_room_for(self, tx: Tx) -> bool:
        return len(self._txs) < self._max_txs and self._bytes + len(tx.encode()) <= self._max_bytes

    # -- changes -----------------------------------------------------------------

    def add(self, tx: Tx) -> bool:
        """Add a transaction the caller has validated.

        Returns ``False``, changing nothing, if a transaction with the same
        content is already pending or was recently committed (under any
        signature), or if it does not fit.
        """
        if not isinstance(tx, Tx):
            raise TypeError("a mempool holds Tx objects")
        key = tx.content_id
        if key in self._txs or self.was_committed(tx) or not self.has_room_for(tx):
            return False
        self._txs[key] = tx
        self._by_tx_id[tx.tx_id] = key
        self._arrived[key] = self._checked[key] = self._blocks
        self._bytes += len(tx.encode())
        return True

    def take(
        self,
        max_txs: int,
        max_bytes: int,
        *,
        max_cost: Optional[int] = None,
        cost: Optional[Callable[[Tx], int]] = None,
    ) -> list[Tx]:
        """Up to ``max_txs`` pending transactions of at most ``max_bytes`` in total, oldest first.

        Nothing is removed.  A transaction that would go over ``max_bytes``
        is passed over and smaller, newer ones may still be taken.

        With ``max_cost`` and ``cost`` (the block's work limit and
        ``ChainApp.tx_cost``) the same holds for work: a transaction that
        would take the total over ``max_cost`` is passed over, so that many
        expensive transactions at the head of the queue do not keep the
        cheap ones behind them out of the block.  A transaction whose cost
        cannot be worked out (``cost`` raises ``ValidationError``) is taken
        and counted as free: the block builder will refuse and report it.
        """
        if isinstance(max_txs, bool) or not isinstance(max_txs, int):
            raise TypeError("max_txs must be an integer")
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
            raise TypeError("max_bytes must be an integer")
        if (max_cost is None) != (cost is None):
            raise TypeError("max_cost and cost go together")
        if max_cost is not None and (isinstance(max_cost, bool) or not isinstance(max_cost, int)):
            raise TypeError("max_cost must be an integer")
        out: list[Tx] = []
        room = max_bytes
        work_left = max_cost
        for tx in self._txs.values():
            if len(out) >= max_txs:
                break
            size = len(tx.encode())
            if size > room:
                continue
            if work_left is not None and cost is not None:
                try:
                    work = cost(tx)
                except ValidationError:
                    work = 0
                if work > work_left:
                    continue
                work_left -= work
            out.append(tx)
            room -= size
        return out

    def _drop(self, key: bytes) -> Tx:
        tx = self._txs.pop(key)
        self._by_tx_id.pop(tx.tx_id, None)
        self._arrived.pop(key, None)
        self._checked.pop(key, None)
        self._bytes -= len(tx.encode())
        return tx

    def remove(self, tx_ids: Iterable[TxOrId]) -> None:
        """Drop these transactions if they are pending.  Unknown ids are ignored.

        Each item is a ``tx_id``, a ``content_id`` or a ``Tx`` (which removes
        the pending transaction with the same content).
        """
        for item in tx_ids:
            key = self._pending_key(item)
            if key is not None:
                self._drop(key)

    def _remember_committed(self, key: bytes, tx_id: Optional[bytes]) -> None:
        old = self._committed.pop(key, None)  # seen again: it becomes the newest
        if old is not None:
            self._committed_tx_ids.pop(old, None)
        self._committed[key] = tx_id
        if tx_id is not None:
            self._committed_tx_ids[tx_id] = key

    def mark_committed(self, tx_ids: Iterable[TxOrId]) -> None:
        """Drop these transactions and refuse them from now on (while they are remembered).

        Pass the transactions themselves (``block.txs``): then every signature
        of the same content is refused.  An id is accepted too; if a pending
        transaction has it, that transaction's content is remembered, and
        otherwise only the id as given (a pool cannot tell the content of a
        transaction it never saw from its ``tx_id``).
        """
        for item in list(tx_ids):
            tx_id: Optional[bytes]
            if isinstance(item, Tx):
                key, tx_id = item.content_id, item.tx_id
                if key in self._txs:
                    self._drop(key)
            else:
                pending = self._pending_key(item)
                if pending is not None:
                    key, tx_id = pending, self._drop(pending).tx_id
                elif isinstance(item, bytes):
                    key, tx_id = item, None
                else:
                    continue
            self._remember_committed(key, tx_id)
        while len(self._committed) > self._max_remembered:
            oldest = next(iter(self._committed))
            forgotten = self._committed.pop(oldest)
            if forgotten is not None:
                self._committed_tx_ids.pop(forgotten, None)

    def block_committed(self, txs: Iterable[TxOrId] = ()) -> list[Tx]:
        """A block with ``txs`` was committed: everything the pool does once per block.

        ``mark_committed(txs)``, forget every remembered rejection (they were
        judged against a state that is gone), count the block, and drop the
        transactions that have now waited ``max_age_blocks`` blocks.  Returns
        the transactions that were dropped for their age, oldest first.
        """
        self.mark_committed(txs)
        self.forget_rejects()
        self._blocks += 1
        evicted: list[Tx] = []
        if self._max_age is not None:
            # Arrival order is age order, so the old ones are at the front.
            while self._txs:
                key = next(iter(self._txs))
                if self._blocks - self._arrived[key] < self._max_age:
                    break
                evicted.append(self._drop(key))
        return evicted

    def clear(self) -> None:
        """Drop every pending transaction.  The memory of committed ids stays."""
        self._txs.clear()
        self._by_tx_id.clear()
        self._arrived.clear()
        self._checked.clear()
        self._bytes = 0

    # -- re-validation -------------------------------------------------------------

    def due_for_recheck(self, limit: int) -> list[Tx]:
        """Up to ``limit`` pending transactions that were not validated since the last block.

        Least recently validated first, and among those the oldest first, so
        that repeated calls (one per block) go round the whole pool however
        large it is.  Tell the pool about the ones that are still valid with
        ``mark_checked`` and ``remove`` the others.
        """
        if isinstance(limit, bool) or not isinstance(limit, int):
            raise TypeError("limit must be an integer")
        if limit <= 0:
            return []
        due = [(checked, key) for key, checked in self._checked.items() if checked < self._blocks]
        # A stable sort: within one "last checked" the dictionary's arrival order is kept.  Always,
        # not only when there are more than ``limit``: a caller that stops early (the driver does,
        # when checking has cost enough) must still get round the whole pool.
        due.sort(key=lambda entry: entry[0])
        del due[limit:]
        return [self._txs[key] for _, key in due]

    def mark_checked(self, tx: TxOrId) -> None:
        """``tx`` (pending) was found valid against the state after the last block."""
        key = self._pending_key(tx)
        if key is not None:
            self._checked[key] = self._blocks

    # -- rejections ------------------------------------------------------------------

    @staticmethod
    def _reject_key(tx: Tx) -> bytes:
        # A forgery shares its content id with the transaction it imitates; see the module docstring.
        if tx.is_signed and not tx.signature_valid():
            return tx.tx_id
        return tx.content_id

    def remember_reject(self, tx: Tx, reason: str = "") -> None:
        """Remember that ``tx`` was refused (``reason``, shortened, is what ``rejected_reason`` returns)."""
        if not isinstance(tx, Tx):
            raise TypeError("a mempool remembers Tx objects")
        key = self._reject_key(tx)
        self._forget_reject(key)
        self._rejects[key] = (str(reason)[:MAX_REJECT_REASON_CHARS], tx.tx_id)
        self._rejected_tx_ids[tx.tx_id] = key
        while len(self._rejects) > self._max_rejects:
            self._forget_reject(next(iter(self._rejects)))

    def _forget_reject(self, key: bytes) -> None:
        entry = self._rejects.pop(key, None)
        if entry is not None and self._rejected_tx_ids.get(entry[1]) == key:
            del self._rejected_tx_ids[entry[1]]

    def rejected_by_id(self, tx_id: object) -> Optional[str]:
        """Why the transaction with exactly this ``tx_id`` was refused, if it is remembered.

        A dictionary lookup and nothing else: no signature is checked.  It
        knows the bytes that were refused, not other signatures of the same
        content; ``rejected_reason`` knows those too.
        """
        if not isinstance(tx_id, bytes):
            return None
        key = self._rejected_tx_ids.get(tx_id)
        entry = None if key is None else self._rejects.get(key)
        return None if entry is None else entry[0]

    def rejected_reason(self, tx: Tx) -> Optional[str]:
        """Why ``tx`` was refused, if it was since the last block and is still remembered; else ``None``."""
        if not isinstance(tx, Tx) or not self._rejects:
            return None
        known = self.rejected_by_id(tx.tx_id)
        if known is not None:
            return known
        entry = self._rejects.get(self._reject_key(tx))
        return None if entry is None else entry[0]

    def forget_rejects(self) -> None:
        """Forget every remembered rejection (the state they were judged against has changed)."""
        self._rejects.clear()
        self._rejected_tx_ids.clear()
