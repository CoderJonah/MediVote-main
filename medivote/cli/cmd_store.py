"""``medivote store``: verify and inspect a block store, offline.

Both commands verify the *whole* store against the genesis document before
they print anything: every record checksum, every block (its link to the
block before it, its transaction root and signatures) and every commit
(signed by more than two thirds of the genesis validators' voting power).
``store verify`` then re-reads everything from disk and walks the chain once
more through the store's read path.  They do not re-execute transactions,
so ``state_root`` is not checked here.

What "read-only" means here, exactly
------------------------------------
* A directory that is not a block store is refused.  It is never turned
  into an empty store that would then "verify" at height 0.
* A store that another process has open (a running node) is refused: the
  store's lock is exclusive.  Stop the node or verify a copy.
* The block store has no read-only mode.  Opening it does what a node does
  when it starts: if the last segment ends in an *incomplete record* (the
  trace of a crash in the middle of a write), that tail is truncated, and a
  missing or stale height mark (``HIGHWATER``) is written.  Committed blocks
  are never changed or dropped; damage to one makes the command fail.  When
  either repair happens the command says so on standard error.  To verify
  with a guarantee that not one byte changes, verify a copy.
"""

from __future__ import annotations

import argparse
import os
import stat
from typing import Any

from ..chain.block import Block, commit_finalises
from ..chain.commit import Commit
from ..chain.genesis import Genesis
from ..chain.store import BlockStore
from ..errors import MediVoteError
from .common import (
    EXIT_OK,
    CliError,
    Subparsers,
    UsageError,
    add_command,
    add_group,
    emit,
    load_genesis,
    safe_text,
    warn,
)

_STORE_META = "store.json"
_HEIGHT_MARK = "HIGHWATER"


def _is_regular(path: str) -> bool:
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def open_existing_store(directory: str, genesis: Genesis) -> BlockStore:
    """Open, with full verification, a block store that already exists.

    Raises :class:`CliError` if ``directory`` is not a block store (nothing
    is created), belongs to another chain, is open elsewhere, or fails
    verification.  Warns on standard error if opening repaired anything.
    """
    if not os.path.isdir(directory):
        raise CliError(f"there is no block store directory {directory!r}")
    if not _is_regular(os.path.join(directory, _STORE_META)):
        raise CliError(f"{directory!r} is not a block store: it has no {_STORE_META}")
    had_mark = os.path.lexists(os.path.join(directory, _HEIGHT_MARK))
    try:
        store = BlockStore(directory, genesis, verify="full")
    except MediVoteError as exc:
        raise CliError(f"block store {directory!r} does not verify: {exc}") from exc
    if store.recovered_bytes:
        warn(
            f"removed {store.recovered_bytes} bytes of an incomplete final record from {directory!r} "
            "(the trace of an interrupted write; no committed block was changed)"
        )
    if not had_mark:
        warn(f"{directory!r} had no height mark ({_HEIGHT_MARK}); one was written for height {store.height}")
    return store


def _walk(store: BlockStore, genesis: Genesis) -> None:
    """Follow the chain from the genesis document to the tip, trusting only what the store hands out."""
    expected_prev = genesis.hash()
    count = 0
    for block, commit in store.iter_blocks():
        count += 1
        if block.header.height != count:
            raise CliError(f"block {count} of the store says it has height {block.header.height}")
        if block.header.prev_hash != expected_prev:
            raise CliError(f"block {count} does not link to the block before it")
        block_hash = block.hash()
        if not commit_finalises(commit, genesis, count, block_hash):
            raise CliError(f"the commit stored with block {count} does not finalise it")
        expected_prev = block_hash
    if count != store.height:
        raise CliError(f"the store reports height {store.height} but hands out {count} blocks")
    if expected_prev != store.tip_hash:
        raise CliError("the store's tip is not the last block it hands out")


def _summary(store: BlockStore, genesis: Genesis) -> dict[str, Any]:
    return {
        "chain_id": genesis.chain_id,
        "genesis_hash": genesis.hash().hex(),
        "height": store.height,
        "recovered_bytes": store.recovered_bytes,
        "tip_hash": store.tip_hash.hex(),
    }


def _summary_lines(summary: dict[str, Any]) -> list[str]:
    return [
        f"chain id: {summary['chain_id']}",
        f"genesis hash: {summary['genesis_hash']}",
        f"height: {summary['height']}",
        f"tip hash: {summary['tip_hash']}",
    ]


def _verify(args: argparse.Namespace) -> int:
    genesis = load_genesis(args.genesis)
    with open_existing_store(args.directory, genesis) as store:
        try:
            store.verify_all()
            _walk(store, genesis)
        except MediVoteError as exc:
            raise CliError(f"block store {args.directory!r} does not verify: {exc}") from exc
        summary = _summary(store, genesis)
    summary["verified"] = True
    lines = [*_summary_lines(summary), "verified: every block and commit, against the genesis document"]
    if summary["height"] == 0:
        # True, and it must not read like more than it is: nothing was there to check.
        lines.append("note: the store is empty (height 0): it belongs to this chain, and there was no block to check")
    emit(args, summary, lines)
    return EXIT_OK


def _block_obj(block: Block, commit: Commit, genesis: Genesis) -> dict[str, Any]:
    header = block.header
    signers = [entry.validator for entry in commit.signatures]
    return {
        "block_hash": block.hash().hex(),
        "commit": {
            "power": genesis.validators.power_of_signers(signers),
            "quorum_power": genesis.validators.quorum_power,
            "round": commit.round,
            "signers": [key.hex() for key in signers],
        },
        "header": header.to_obj(),
        "transactions": [
            {
                "id": tx.tx_id.hex(),
                "signer": None if tx.signer is None else tx.signer.hex(),
                "type": tx.type,
            }
            for tx in block.txs
        ],
    }


def _block_lines(obj: dict[str, Any]) -> list[str]:
    header = obj["header"]
    commit = obj["commit"]
    lines = [
        f"block: {header['height']}",
        f"block hash: {obj['block_hash']}",
        f"time (ms): {header['time_ms']}",
        f"previous hash: {header['prev_hash']}",
        f"proposer: {header['proposer']}",
        f"transaction root: {header['tx_root']}",
        f"state root: {header['state_root']}",
        f"validators hash: {header['validators_hash']}",
        f"last commit hash: {header['last_commit_hash']}",
        f"commit: round {commit['round']}, {len(commit['signers'])} signatures, "
        f"power {commit['power']} (quorum {commit['quorum_power']})",
        f"transactions: {len(obj['transactions'])}",
    ]
    for tx in obj["transactions"]:
        signer = "unsigned" if tx["signer"] is None else f"signer {tx['signer']}"
        lines.append(f"  {tx['id']} {safe_text(tx['type'])} {signer}")
    return lines


def _show(args: argparse.Namespace) -> int:
    genesis = load_genesis(args.genesis)
    height = args.height
    if height is not None and height < 1:
        raise UsageError("--height must be at least 1")
    with open_existing_store(args.directory, genesis) as store:
        summary = _summary(store, genesis)
        summary["block"] = None
        lines = _summary_lines(summary)
        if height is not None:
            if height > store.height:
                raise CliError(f"there is no block {height}: the store ends at height {store.height}")
            try:
                block, commit = store.get_block(height), store.get_commit(height)
            except MediVoteError as exc:
                raise CliError(f"could not read block {height}: {exc}") from exc
            summary["block"] = _block_obj(block, commit, genesis)
            lines += _block_lines(summary["block"])
    emit(args, summary, lines)
    return EXIT_OK


_STORE_WRITES = (
    "nothing in the normal case.  The block store has no read-only mode: like a node starting "
    "up, opening it removes an incomplete final record left by an interrupted write and writes "
    "a missing height mark (HIGHWATER).  Either is reported on standard error; committed blocks "
    "are never changed.  To be sure not one byte changes, run it on a copy."
)
_STORE_REFUSES = (
    "a directory that is not a block store (it is never created, so an empty or mistyped "
    "directory cannot 'verify' at height 0); a store that is open in another process, such as a "
    "running node; a store of another chain; any record, block or commit that does not verify "
    "against the genesis document."
)
_STORE_JSON = {
    "chain_id": "the chain id of the genesis document",
    "genesis_hash": "the hash of the genesis document, hex",
    "height": "the number of blocks in the store",
    "recovered_bytes": "bytes of an incomplete final record removed while opening (0 normally)",
    "tip_hash": "the hash of the last block (the genesis hash for an empty store), hex",
}


def register(subparsers: Subparsers) -> None:
    """Add the ``store`` group."""
    commands = add_group(
        subparsers,
        "store",
        "verify and inspect a block store",
        "Offline checks of a node's block store against the genesis document.  "
        "The store must not be open in a running node.",
    )
    verify = add_command(
        commands,
        "verify",
        _verify,
        "fully verify a block store and print its height and tip hash",
        "Verify every record, block and commit of a block store against the genesis document, then "
        "read everything again and follow the chain from the genesis hash to the tip.  Transactions "
        "are not executed again, so state roots are not checked.",
        writes=_STORE_WRITES,
        refuses=_STORE_REFUSES + "  Exit status 1 if anything at all is wrong.",
        json_keys={**_STORE_JSON, "verified": "always true: a store that does not verify gives exit status 1 and no JSON"},
    )
    show = add_command(
        commands,
        "show",
        _show,
        "print a verified store's height and tip, or one block",
        "Verify a block store like 'store verify' opens it, then print its height and tip hash and, "
        "with --height, one block: its header, its commit and its transactions' ids, types and signers.",
        writes=_STORE_WRITES,
        refuses=_STORE_REFUSES + "  A height the store does not have.",
        json_keys={
            **_STORE_JSON,
            "block": "null without --height; else {block_hash, commit: {power, quorum_power, round, signers}, "
            "header, transactions: [{id, signer, type}]}",
        },
    )
    for parser in (verify, show):
        parser.add_argument("directory", metavar="DIR", help="the block store directory")
        parser.add_argument("--genesis", required=True, metavar="FILE", help="the genesis file of the chain")
    show.add_argument("--height", type=int, default=None, metavar="N", help="show the block at this height")
