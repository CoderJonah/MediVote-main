"""Elections on the chain: the state machine that runs an election from creation to result.

    schema     transaction type names, limits, statuses, state keys
    handlers   the transaction handlers and the end-of-block hook; ``install(app)``
    queries    read-only helpers over the state
    txs        builders that return a ready transaction for every type

``install(app)`` must be called on every node's ``ChainApp`` before it
executes anything.  docs/TRANSACTIONS.md documents the payloads, the state
layout, the limits and the costs.
"""

from . import queries, schema, txs
from .handlers import end_block, install, tie_break_base, tie_seed_from

__all__ = ["end_block", "install", "queries", "schema", "tie_break_base", "tie_seed_from", "txs"]
