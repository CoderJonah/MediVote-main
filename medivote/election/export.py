"""Build the audit transcript of one election from the chain's public record.

The transcript (:class:`medivote.audit.ChainTranscript`) is made from blocks
and the genesis document only: every block from height 1 to the block in
which the election finished (or the last block there is), each with the
commit that made it final.  Nothing is read from a node's state database or
from a view a node computes.

Two things an auditor wants are not in any transaction: the published result
and the chain's own record of the election (how it ended).  Both live in the
state.  The exporter therefore *replays* the blocks through a fresh
application (``ChainApp`` with the election handlers, which checks every
block again, state root included) and takes a Merkle proof of
``election/<id>/meta`` and ``election/<id>/result`` under the state root of
the last exported block.  The auditor verifies those proofs against a header
the validators signed; the exporter is not trusted for them.

Two sources:

* :func:`export_election` takes any iterable of ``(block, commit)`` from
  height 1, so a caller can feed it blocks fetched over HTTP;
* :func:`export_election_from_store` opens a block store directory
  read-only and does the same.

Cost: the replay executes every transaction of the chain up to the end of
the election once (the cost of a node catching up), and the transcript holds
all those blocks.  Errors: a block that does not follow, is not final or
does not execute raises :class:`~medivote.errors.ChainError`; blocks that do
not hold the election raise :class:`~medivote.errors.ValidationError`.
"""

from __future__ import annotations

import os
from typing import Any, Iterable, Union

from ..audit.chain_audit import ChainTranscript
from ..chain.app import ChainApp
from ..chain.block import Block, commit_finalises
from ..chain.commit import Commit
from ..chain.genesis import Genesis
from ..chain.store import BlockStore
from ..errors import ChainError, ValidationError
from . import schema
from .handlers import install

__all__ = ["export_election", "export_election_from_store"]


def export_election(
    blocks: Iterable[tuple[Block, Commit]], genesis: Genesis, election_id: bytes
) -> ChainTranscript:
    """The transcript of ``election_id`` from ``(block, commit)`` pairs starting at height 1.

    Stops reading at the block that finished the election (``tallied`` or
    ``failed``); if the election is not finished, the transcript ends at the
    last block given and its audit will be ``"incomplete"``.
    """
    if not isinstance(genesis, Genesis):
        raise ValidationError("export needs the genesis document")
    election = schema.check_id(election_id)
    app = ChainApp(genesis)
    install(app)
    records: list[dict[str, Any]] = []
    finished = False
    for block, commit in blocks:
        if not isinstance(block, Block) or not isinstance(commit, Commit):
            raise ChainError("export needs (block, commit) pairs")
        height = app.height + 1
        if block.header.height != height:
            raise ChainError(f"expected block {height}, got block {block.header.height}")
        if not commit_finalises(commit, genesis, height, block.hash()):
            raise ChainError(f"the commit of block {height} does not make it final")
        app.apply_block(block)  # validates the block in full, state root included
        records.append({"block": block.to_obj(), "commit": commit.to_obj()})
        meta = schema.load_meta(app.state, election)
        if meta is not None and meta["status"] in (schema.STATUS_TALLIED, schema.STATUS_FAILED):
            finished = True
            break
    if schema.load_config(app.state, election) is None:
        raise ValidationError(
            f"the {len(records)} blocks read do not hold election {election.hex()}"
        )
    meta_proof = app.state.proof(schema.k_meta(election))
    result_proof = app.state.proof(schema.k_result(election)) if finished else None
    return ChainTranscript(
        election_id=election,
        blocks=tuple(records),
        meta_proof=None if meta_proof is None else meta_proof.to_obj(),
        result_proof=None if result_proof is None else result_proof.to_obj(),
    )


def export_election_from_store(
    directory: Union[str, "os.PathLike[str]"], genesis: Genesis, election_id: bytes
) -> ChainTranscript:
    """The transcript of ``election_id`` from a block store directory, opened read-only."""
    store = BlockStore(directory, genesis, read_only=True)
    try:
        return export_election(store.iter_blocks(1), genesis, election_id)
    finally:
        store.close()
