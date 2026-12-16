"""Elections on the chain: the state machine that runs an election from creation to result.

    schema     transaction type names, limits, statuses, state keys
    handlers   the transaction handlers and the end-of-block hook; ``install(app)``
    queries    read-only helpers over the state
    txs        builders that return a ready transaction for every type

``install(app)`` must be called on every node's ``ChainApp`` before it
executes anything.  docs/TRANSACTIONS.md documents the payloads, the state
layout, the limits and the costs.

What other layers need is importable from here: ``install`` and ``end_block``;
``election_tx_cost`` (what a transaction counts towards its block's work limit:
a trustee's tool sizes its decryption batches with it);
the JSON-ready read-only views (``elections_json`` ... ``result_json``, each
takes a ``State`` or ``app.state``) with ``parse_election_id`` for an id that
arrives as text; and the three modules ``queries`` (typed
getters), ``txs`` (transaction builders) and ``schema`` (names and limits).
"""

from . import queries, schema, txs
from .handlers import election_tx_cost, end_block, install, tie_break_base, tie_seed_from
from .queries import (
    ballots_json,
    ceremony_json,
    decryption_json,
    decryption_positions_json,
    election_json,
    elections_json,
    parse_election_id,
    result_json,
    ring_json,
    roll_json,
)

__all__ = [
    "ballots_json",
    "ceremony_json",
    "decryption_json",
    "decryption_positions_json",
    "election_json",
    "election_tx_cost",
    "elections_json",
    "end_block",
    "install",
    "parse_election_id",
    "queries",
    "result_json",
    "ring_json",
    "roll_json",
    "schema",
    "tie_break_base",
    "tie_seed_from",
    "txs",
]
