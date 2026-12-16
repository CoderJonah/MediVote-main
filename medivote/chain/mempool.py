"""The mempool: transactions that passed ``ChainApp.check_tx`` and wait for a block.

A plain first-in, first-out pool with two limits (number of transactions and
total encoded bytes).  It does not validate anything: the caller runs
``check_tx`` first.  Transactions can go stale while they wait (the state
moves on); a stale one is found when a block is built from it and is then
removed by the caller.

The pool also remembers the ids of the transactions that were recently put
into blocks (``mark_committed``) and refuses to take those again.  That is
hygiene, not replay protection: the memory is bounded and a signer can give
the same content a new id by signing it again.  Handlers make replays
invalid; this only keeps honest re-submissions out of the pool.

Not thread safe.
"""

from __future__ import annotations

from typing import Iterable

from ..errors import ValidationError
from .tx import Tx

DEFAULT_MAX_TXS = 5000
DEFAULT_MAX_BYTES = 64 << 20
DEFAULT_MAX_REMEMBERED = 100_000


class MempoolFull(ValidationError):
    """The transaction is fine but the pool has no room for it now."""


def _positive(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer")
    return value


class Mempool:
    """Pending transactions, oldest first."""

    def __init__(
        self,
        *,
        max_txs: int = DEFAULT_MAX_TXS,
        max_bytes: int = DEFAULT_MAX_BYTES,
        max_remembered: int = DEFAULT_MAX_REMEMBERED,
    ) -> None:
        self._max_txs = _positive(max_txs, "max_txs")
        self._max_bytes = _positive(max_bytes, "max_bytes")
        self._max_remembered = _positive(max_remembered, "max_remembered")
        self._txs: dict[bytes, Tx] = {}  # insertion order is arrival order
        self._bytes = 0
        self._committed: dict[bytes, None] = {}  # an ordered set, oldest first

    # -- queries -----------------------------------------------------------------

    def __len__(self) -> int:
        return len(self._txs)

    def __contains__(self, tx_id: object) -> bool:
        return tx_id in self._txs

    @property
    def total_bytes(self) -> int:
        """Sum of the encoded sizes of the pending transactions."""
        return self._bytes

    def was_committed(self, tx_id: object) -> bool:
        """True iff ``tx_id`` is among the recently committed ids this pool remembers."""
        return tx_id in self._committed

    def has_room_for(self, tx: Tx) -> bool:
        return len(self._txs) < self._max_txs and self._bytes + len(tx.encode()) <= self._max_bytes

    # -- changes -----------------------------------------------------------------

    def add(self, tx: Tx) -> bool:
        """Add a transaction the caller has validated.

        Returns ``False``, changing nothing, if it is already pending, was
        recently committed, or does not fit.
        """
        if not isinstance(tx, Tx):
            raise TypeError("a mempool holds Tx objects")
        tx_id = tx.tx_id
        if tx_id in self._txs or tx_id in self._committed or not self.has_room_for(tx):
            return False
        self._txs[tx_id] = tx
        self._bytes += len(tx.encode())
        return True

    def take(self, max_txs: int, max_bytes: int) -> list[Tx]:
        """Up to ``max_txs`` pending transactions of at most ``max_bytes`` in total, oldest first.

        Nothing is removed.  A transaction that would go over ``max_bytes``
        is passed over and smaller, newer ones may still be taken.
        """
        if isinstance(max_txs, bool) or not isinstance(max_txs, int):
            raise TypeError("max_txs must be an integer")
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
            raise TypeError("max_bytes must be an integer")
        out: list[Tx] = []
        room = max_bytes
        for tx in self._txs.values():
            if len(out) >= max_txs:
                break
            size = len(tx.encode())
            if size <= room:
                out.append(tx)
                room -= size
        return out

    def remove(self, tx_ids: Iterable[bytes]) -> None:
        """Drop these transactions if they are pending.  Unknown ids are ignored."""
        for tx_id in tx_ids:
            tx = self._txs.pop(tx_id, None)
            if tx is not None:
                self._bytes -= len(tx.encode())

    def mark_committed(self, tx_ids: Iterable[bytes]) -> None:
        """Drop these transactions and refuse them from now on (while they are remembered)."""
        ids = list(tx_ids)
        self.remove(ids)
        for tx_id in ids:
            self._committed.pop(tx_id, None)  # seen again: it becomes the newest
            self._committed[tx_id] = None
        while len(self._committed) > self._max_remembered:
            del self._committed[next(iter(self._committed))]

    def clear(self) -> None:
        """Drop every pending transaction.  The memory of committed ids stays."""
        self._txs.clear()
        self._bytes = 0
