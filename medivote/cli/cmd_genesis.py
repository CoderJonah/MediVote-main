"""``medivote genesis``: write and inspect the genesis document of a chain.

The genesis document fixes the chain id, the validators and their voting
power, the administrators who may create elections, and the chain's limits.
Its hash identifies the chain: everyone who runs or verifies it compares
that hash (``genesis show``) before anything else.

Keys are given as public keys, 64 lower-case hex digits (what ``keys new``
and ``keys show --verify`` print).  A key *file* is deliberately not
accepted in their place: its public label is not authenticated without the
password, and a genesis document must not be built from a label somebody
could have edited.
"""

from __future__ import annotations

import argparse
import os
import time
from typing import Any

from ..chain.genesis import MAX_BLOCK_COST_LIMIT, ChainParams, Genesis
from ..chain.validators import MAX_POWER, Validator, ValidatorSet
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
    parse_public_key,
    safe_text,
    write_new_file,
)


def _validator(text: str) -> Validator:
    """``KEY`` or ``KEY:POWER`` as a :class:`Validator` (power 1 when not given)."""
    key_text, colon, power_text = text.partition(":")
    key = parse_public_key(key_text, "a validator key")
    power = 1
    if colon:
        if not (power_text.isascii() and power_text.isdigit()) or len(power_text) > 7:
            raise UsageError(f"validator power must be a whole number between 1 and {MAX_POWER}")
        power = int(power_text)
        if not 1 <= power <= MAX_POWER:
            raise UsageError(f"validator power must be a whole number between 1 and {MAX_POWER}")
    return Validator(public_key=key, power=power)


def _describe(genesis: Genesis) -> dict[str, Any]:
    validators = genesis.validators
    return {
        "admins": [key.hex() for key in genesis.admins],
        "chain_id": genesis.chain_id,
        "genesis_hash": genesis.hash().hex(),
        "genesis_time_ms": genesis.genesis_time_ms,
        "max_faulty_power": validators.max_faulty_power,
        "params": genesis.params.to_obj(),
        "quorum_power": validators.quorum_power,
        "total_power": validators.total_power,
        "validators": validators.to_obj(),
        "validators_hash": genesis.validators_hash.hex(),
    }


def _lines(genesis: Genesis) -> list[str]:
    validators = genesis.validators
    lines = [
        f"genesis hash: {genesis.hash().hex()}",
        f"chain id: {genesis.chain_id}",
        f"genesis time (ms): {genesis.genesis_time_ms}",
        f"validators: {len(validators)}",
    ]
    for validator in validators.validators:
        name = f" name={safe_text(validator.name)}" if validator.name else ""
        lines.append(f"  {validator.public_key.hex()} power={validator.power}{name}")
    lines += [
        f"total power: {validators.total_power}",
        f"quorum power: {validators.quorum_power}",
        f"tolerated faulty power: {validators.max_faulty_power}",
        f"validators hash: {genesis.validators_hash.hex()}",
        f"administrators: {len(genesis.admins)}",
    ]
    lines += [f"  {key.hex()}" for key in genesis.admins]
    lines.append("parameters:")
    lines += [f"  {name}: {value}" for name, value in sorted(genesis.params.to_obj().items())]
    return lines


def _init(args: argparse.Namespace) -> int:
    path: str = args.out
    if os.path.lexists(path):
        raise CliError(f"{path!r} already exists; refusing to overwrite it")
    if not os.path.isdir(os.path.dirname(path) or "."):
        raise CliError(f"cannot write {path!r}: its directory does not exist (it is not created)")
    validators = [_validator(text) for text in args.validator]
    admins = [parse_public_key(text, "an administrator key") for text in args.admin]
    time_ms = time.time_ns() // 1_000_000 if args.time_ms is None else args.time_ms
    try:
        chosen: dict[str, int] = {}
        if args.block_interval_ms is not None:
            chosen["block_interval_ms"] = args.block_interval_ms
        if args.max_block_cost is not None:
            # ChainParams refuses anything outside 1..MAX_BLOCK_COST_LIMIT; a limit below what one
            # transaction of the chain costs would keep that kind of transaction out for ever, which
            # only the application knows, so it is not judged here.
            chosen["max_block_cost"] = args.max_block_cost
        params = ChainParams(**chosen)
        genesis = Genesis(
            chain_id=args.chain_id,
            genesis_time_ms=time_ms,
            validators=ValidatorSet(validators),
            admins=tuple(admins),
            params=params,
        )
    except MediVoteError as exc:
        raise UsageError(f"not a valid genesis document: {exc}") from exc
    # Not ``genesis.save``: that replaces whatever is at the path, and between the check above
    # and this line another process may have put a file (or a symbolic link) there.
    write_new_file(path, genesis.encode())
    if Genesis.load(path).hash() != genesis.hash():  # pragma: no cover - the file system lied
        raise CliError(f"{path!r} does not read back as the genesis document that was written")
    obj = _describe(genesis)
    obj["file"] = path
    emit(args, obj, [f"genesis file: {safe_text(path)}", *_lines(genesis)])
    return EXIT_OK


def _show(args: argparse.Namespace) -> int:
    genesis = load_genesis(args.file)
    emit(args, _describe(genesis), _lines(genesis))
    return EXIT_OK


_GENESIS_JSON = {
    "admins": "the administrators' public keys, hex",
    "chain_id": "the chain id",
    "genesis_hash": "the hash that identifies the chain, hex",
    "genesis_time_ms": "genesis time, Unix milliseconds",
    "max_faulty_power": "the voting power that may be faulty without breaking the chain",
    "params": "the chain's limits, an object of whole numbers",
    "quorum_power": "the voting power a commit needs (more than two thirds of the total)",
    "total_power": "the sum of the validators' voting power",
    "validators": "a list of {name, power, public_key}, in the document's canonical order",
    "validators_hash": "the hash of the validator set, hex",
}


def register(subparsers: Subparsers) -> None:
    """Add the ``genesis`` group."""
    commands = add_group(
        subparsers,
        "genesis",
        "create and inspect genesis documents",
        "The genesis document is what every participant must agree on before block 1.",
    )
    init = add_command(
        commands,
        "init",
        _init,
        "write a new genesis document",
        "Write the genesis document of a new chain from the validators' and administrators' public "
        "keys and print its hash, which identifies the chain.",
        writes="the genesis document FILE (--out), as canonical JSON.  Nothing else.",
        refuses="to replace an existing FILE; a key that is not 64 lower-case hex digits (a key file "
        "is not accepted in place of a public key: its label is not authenticated) or that is a "
        "small-order point; an invalid chain id, voting power, validator set or parameter.  Nothing "
        "is written when anything is refused.",
        json_keys={**_GENESIS_JSON, "file": "the genesis file's path, as given"},
    )
    init.add_argument("--chain-id", required=True, metavar="ID", help="lower-case letters, digits and '-'")
    init.add_argument(
        "--validator",
        required=True,
        action="append",
        metavar="KEY[:POWER]",
        help="a validator's public key in hex, optionally with its voting power (default 1); repeat",
    )
    init.add_argument(
        "--admin",
        required=True,
        action="append",
        metavar="KEY",
        help="an administrator's public key in hex; repeat",
    )
    init.add_argument("--out", required=True, metavar="FILE", help="the genesis file to create")
    init.add_argument(
        "--time-ms", type=int, default=None, metavar="N", help="genesis time in Unix milliseconds (default: now)"
    )
    init.add_argument(
        "--block-interval-ms", type=int, default=None, metavar="N", help="target time between blocks"
    )
    init.add_argument(
        "--max-block-cost",
        type=int,
        default=None,
        metavar="N",
        help="the most work the transactions of one block may cost together, in units of about a "
        f"millisecond of checking (1 to {MAX_BLOCK_COST_LIMIT}; default: not set, and the limit is the "
        "chain's max_txs_per_block).  It is part of the genesis document and of its hash",
    )

    show = add_command(
        commands,
        "show",
        _show,
        "print a genesis document's hash, validators, quorum and parameters",
        "Print a genesis document's hash, its validators with their voting power, the quorum, the "
        "administrators and the chain's parameters.  Compare the hash with the other participants'.",
        writes="nothing.",
        refuses="a file that is not a genesis document in canonical form (a document that would hash "
        "differently after being written again is not shown as if it were fine).",
        json_keys=_GENESIS_JSON,
    )
    show.add_argument("file", metavar="FILE", help="the genesis file")
