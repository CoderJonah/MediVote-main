"""``medivote election ...``: run an election against a node, one role and one step at a time.

Every command talks to one node over HTTP (``--node``) and holds the chain's
genesis document (``--genesis``).  Whatever a command acts on or reports is
read with a proof under the state root of a block that a quorum of the
genesis validators committed (:mod:`medivote.client.http`), so the node is
not trusted for it; a node can still withhold, that is, claim that
something is not on the chain yet.  The work itself is done by the actors
of :mod:`medivote.election.actors`, and every command is safe to repeat: it
looks at the chain first and sends nothing that is already there.

    create         administrator: put an election definition on the chain
    status         anyone: where an election stands
    trustee-step   trustee: do the next thing this trustee owes, and say what it was
    registration   voter: write the roll entry (public key and proof) the registrar needs
    roll-add       registrar: add voters' roll entries
    roll-seal      registrar: seal the roll
    vote           voter: cast a ranking, given as candidate names
    verify-vote    voter: is my ballot on the chain, and does the result count it?
    decrypt        trustee: publish this trustee's decryption shares
    result         anyone: the result, with --report in plain words

There is no ``close`` command: an election closes by itself, in the first
block whose time is at or after its closing time.

Secrets: passwords come from a prompt, a file or a named environment
variable, never from an argument.  No command prints a key, a password or
anything of a trustee's state file, and ``vote`` and ``verify-vote`` never
print the ranking.
"""

from __future__ import annotations

import argparse
import json
import os
from typing import Any, Optional, Sequence

from ..client.http import NodeClient
from ..crypto.group import scalar_from_bytes
from ..crypto.sigs import SigningKey
from ..election import queries, schema
from ..election.actors import (
    Administrator,
    Registrar,
    Step,
    Trustee,
    Voter,
    ranking_from_names,
    verified_result,
)
from ..errors import MediVoteError
from ..protocol.election import ElectionConfig
from ..protocol.roll import RollEntry
from ..protocol.voter import VoterKey
from ..tally.report import explain
from ..tally.rules import TallyResult
from . import common
from .common import (
    EXIT_OK,
    CliError,
    Subparsers,
    UsageError,
    add_command,
    add_group,
    add_password_option,
    emit,
    load_genesis,
    load_signing_key,
    open_key_file,
    password_from_args,
    safe_text,
    write_new_file,
)

MAX_INPUT_BYTES = 1024 * 1024
MAX_RANKING_FILE_BYTES = 16 * 1024

_STEP_KEYS = {
    "action": "what was done (or would be done): a transaction type, 'wait' or 'nothing'",
    "detail": "one sentence about it",
    "done": "true if this role owes the election nothing more",
    "election_id": "the election, hex",
    "height": "the block the transaction is in, or null if none was sent",
    "role": "who acted: administrator, registrar, trustee or voter",
    "sent": "true if this call put a transaction into a block",
    "tx_id": "that transaction's id, hex, or null",
    "waiting": "true if there is nothing to do until someone else acts or time passes",
}


# -- shared pieces ---------------------------------------------------------------------


def _node_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--node", required=True, metavar="URL", help="the node to talk to, http://HOST:PORT")
    parser.add_argument(
        "--genesis", required=True, metavar="FILE", help="the chain's genesis document: what the node's answers are checked against"
    )


def _election_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--election", required=True, metavar="ID", help="the election's id, 64 hex digits")


def _client(args: argparse.Namespace) -> NodeClient:
    genesis = load_genesis(args.genesis)
    try:
        return NodeClient.from_url(args.node, genesis=genesis)
    except MediVoteError as exc:
        raise UsageError(f"--node: {exc}") from None


def _election_id(args: argparse.Namespace) -> bytes:
    try:
        return queries.parse_election_id(args.election)
    except MediVoteError as exc:
        raise UsageError(f"--election: {exc}") from None


def _reject_float(_: str) -> Any:
    raise ValueError("a number that is not an integer")


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("a key twice")
    return obj


def _read_json(path: str, what: str) -> Any:
    """The JSON in a small file a person may have written by hand (no floats, no duplicate keys)."""
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_INPUT_BYTES + 1)
    except OSError as exc:
        raise CliError(f"{what} {path!r} cannot be read: {exc.strerror or type(exc).__name__}") from None
    if len(data) > MAX_INPUT_BYTES:
        raise CliError(f"{what} {path!r} is larger than {MAX_INPUT_BYTES} bytes")
    try:
        return json.loads(
            data.decode("utf-8"), parse_float=_reject_float, parse_constant=_reject_float, object_pairs_hook=_no_duplicates
        )
    except (ValueError, RecursionError):
        raise CliError(f"{what} {path!r} is not JSON this command accepts (UTF-8, integers only, no key twice)") from None


def _step_output(args: argparse.Namespace, election_id: bytes, step: Step, extra: Sequence[str] = ()) -> int:
    obj = dict(step.to_obj(), election_id=election_id.hex())
    lines = [f"{safe_text(step.role)}: {safe_text(step.detail)}"]
    if step.sent and step.tx_id is not None:
        lines.append(f"transaction {step.tx_id.hex()} in block {step.height}")
    elif step.waiting:
        lines.append("nothing was sent: there is nothing to do yet")
    else:
        lines.append("nothing was sent")
    lines.extend(extra)
    emit(args, obj, lines)
    return EXIT_OK


def _backup_lines(args: argparse.Namespace, step: Step) -> list[str]:
    """What a trustee is told, in text output, when the state file has just become irreplaceable.

    (With --json the same warning is part of ``detail``: see ``actors.BACKUP_NOTICE``.)
    """
    if not (step.sent and step.action == schema.TX_DKG_PRECOMMIT):
        return []
    return [
        f"IMPORTANT: copy the state file {safe_text(args.state_file)} to a safe place now, and keep its password.",
        "This trustee's commitment hash is on the chain: the file cannot be made again, and without it this trustee",
        "cannot finish the key ceremony (the election then fails) or decrypt. A copy made now is enough for later steps.",
    ]


def _trustee_options(parser: argparse.ArgumentParser) -> None:
    _node_options(parser)
    _election_option(parser)
    # The kind comes first in these two: argparse wraps an option's help at hyphens, and at the end of the
    # sentence "trustee-transport" was cut in two ("trustee-" / "transport") at the usual 80 columns.
    parser.add_argument("--key-file", required=True, metavar="KEYFILE", help="kind trustee-sign: the trustee's signing key file")
    parser.add_argument(
        "--transport-key-file", required=True, metavar="KEYFILE", help="kind trustee-transport: the trustee's transport key file"
    )
    parser.add_argument(
        "--state-file",
        required=True,
        metavar="FILE",
        help="this trustee's state file for this election: created (encrypted, mode 0600) at the first step and needed "
        "for every later one; keep a copy, without it the trustee cannot go on",
    )
    add_password_option(parser, what="the signing key file's password")
    add_password_option(parser, "--transport-password-file", "the transport key file's password")
    add_password_option(parser, "--state-password-file", "the state file's password")


def _signing_key(args: argparse.Namespace, kind: str) -> SigningKey:
    """The signing key in --key-file; a missing or malformed file fails before any password is asked for."""
    common.load_key_file(args.key_file, "--key-file")
    password = password_from_args(args, f"Password for {args.key_file}")
    return load_signing_key(args.key_file, password, (kind,), option="--key-file")


def _voter_key(args: argparse.Namespace) -> tuple[VoterKey, str]:
    """The voter key in --voter-key-file and its public label."""
    common.load_key_file(args.voter_key_file, "--voter-key-file")
    password = password_from_args(args, f"Password for {args.voter_key_file}")
    _, secret, public = open_key_file(args.voter_key_file, password, ("voter",), option="--voter-key-file")
    return VoterKey(scalar_from_bytes(secret)), public


def _trustee(args: argparse.Namespace) -> Trustee:
    client = _client(args)
    common.load_key_file(args.transport_key_file, "--transport-key-file")
    sign_key = _signing_key(args, "trustee-sign")
    _, transport, _ = open_key_file(
        args.transport_key_file,
        password_from_args(args, f"Password for {args.transport_key_file}", flag="--transport-password-file"),
        ("trustee-transport",),
        option="--transport-key-file",
    )
    state_password = password_from_args(
        args, f"Password for the state file {args.state_file}", flag="--state-password-file", new=not os.path.lexists(args.state_file)
    )
    return Trustee(client, sign_key, scalar_from_bytes(transport), args.state_file, state_password, scrypt_n=common.SCRYPT_N)


def _names(args: argparse.Namespace, positional: Sequence[str], file_option: Optional[str]) -> list[str]:
    """Candidate names, best first: from the arguments or, one a line, from a file."""
    if file_option is None:
        return list(positional)
    if positional:
        raise UsageError("give the ranking as arguments or in a file, not both")
    try:
        with open(file_option, "rb") as handle:
            data = handle.read(MAX_RANKING_FILE_BYTES + 1)
        text = data.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        raise CliError("the ranking file cannot be read as UTF-8 text") from None
    if len(data) > MAX_RANKING_FILE_BYTES:
        raise CliError("the ranking file is too large")
    return [line.strip() for line in text.splitlines() if line.strip()]


# -- the commands ----------------------------------------------------------------------


def _create(args: argparse.Namespace) -> int:
    client = _client(args)
    try:
        config = ElectionConfig.from_obj(_read_json(args.config, "the election definition"))
        config.validate()
    except MediVoteError as exc:
        raise CliError(f"{args.config!r} is not an election definition: {exc}") from None
    step = Administrator(client, _signing_key(args, "admin")).create(config)
    return _step_output(args, config.election_id, step)


def _status(args: argparse.Namespace) -> int:
    client = _client(args)
    election_id = _election_id(args)
    view = client.verified_view()
    config = queries.get_config(view, election_id)
    meta = queries.get_meta(view, election_id)
    if config is None or meta is None:
        raise CliError("the node shows no such election on this chain")
    block = client.verified_block(view.last_height)
    status = schema.status_at(config, meta, block.header.time_ms)
    failure = meta.get("failure") if isinstance(meta.get("failure"), dict) else None
    obj = {
        "ballot_mode": config.ballot_mode,
        "ballots": int(meta["ballots"]),
        "candidates": list(config.candidates),
        "ceremony_complete": bool(meta["dkg_complete"]),
        "closes_at_ms": config.closes_at_ms,
        "election_id": election_id.hex(),
        "failure": failure,
        "height": block.header.height,
        "opens_at_ms": config.opens_at_ms,
        "rings": int(meta["ring_count"]),
        "roll_count": int(meta["roll_count"]),
        "roll_sealed": bool(meta["roll_sealed"]),
        "status": status,
        "tally_rule": config.tally_rule,
        "threshold": config.threshold,
        "time_ms": block.header.time_ms,
        "title": config.title,
        "trustees": len(config.trustees),
    }
    lines = [
        f"election:   {election_id.hex()}",
        f"title:      {safe_text(config.title)}",
        f"status:     {status} (at block {block.header.height})",
        f"candidates: {', '.join(safe_text(name) for name in config.candidates)}",
        f"ballots:    {config.ballot_mode}, counted by {config.tally_rule}",
        f"trustees:   {len(config.trustees)}, any {config.threshold} decrypt; key ceremony "
        + ("complete" if meta["dkg_complete"] else "not complete"),
        f"roll:       {int(meta['roll_count'])} voter(s), " + ("sealed" if meta["roll_sealed"] else "not sealed")
        + f", {int(meta['ring_count'])} ring(s)",
        f"cast:       {int(meta['ballots'])} ballot(s)",
    ]
    if failure is not None:
        lines.append(f"failure:    {safe_text(failure.get('reason'))}")
    emit(args, obj, lines)
    return EXIT_OK


def _trustee_step(args: argparse.Namespace) -> int:
    election_id = _election_id(args)
    trustee = _trustee(args)
    step = trustee.next_step(election_id) if args.dry_run else trustee.step(election_id)
    return _step_output(args, election_id, step, _backup_lines(args, step))


def _decrypt(args: argparse.Namespace) -> int:
    election_id = _election_id(args)
    return _step_output(args, election_id, _trustee(args).decrypt(election_id))


def _registration(args: argparse.Namespace) -> int:
    election_id = _election_id(args)
    voter_key, public = _voter_key(args)
    entry = voter_key.registration(election_id)
    text = json.dumps(entry.to_obj(), sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    write_new_file(args.out, text.encode("ascii"))
    emit(
        args,
        {"election_id": election_id.hex(), "out": args.out, "public": public},
        [f"wrote the roll entry of voter key {public} to {safe_text(args.out)}", "give that file to the registrar"],
    )
    return EXIT_OK


def _entries(paths: Sequence[str]) -> list[RollEntry]:
    entries: list[RollEntry] = []
    for path in paths:
        obj = _read_json(path, "the roll entry file")
        try:
            for item in obj if isinstance(obj, list) else [obj]:
                entries.append(RollEntry.from_obj(item))
        except MediVoteError as exc:
            raise CliError(f"{path!r} does not hold roll entries: {exc}") from None
    return entries


def _registrar(args: argparse.Namespace) -> Registrar:
    client = _client(args)
    return Registrar(client, _signing_key(args, "registrar"))


def _roll_add(args: argparse.Namespace) -> int:
    election_id = _election_id(args)
    entries = _entries(args.entries)
    return _step_output(args, election_id, _registrar(args).add(election_id, entries))


def _roll_seal(args: argparse.Namespace) -> int:
    election_id = _election_id(args)
    if args.count is not None and args.count < 0:
        raise UsageError("--count is the number of voters, not a negative number")
    return _step_output(args, election_id, _registrar(args).seal(election_id, expected_count=args.count))


def _config(client: NodeClient, election_id: bytes) -> ElectionConfig:
    """The election's definition, read with its proof."""
    config = queries.get_config(client.verified_view(), election_id)
    if config is None:
        raise CliError("the node shows no such election on this chain")
    return config


def _vote(args: argparse.Namespace) -> int:
    election_id = _election_id(args)
    names = _names(args, args.candidates, args.ranking_file)
    if args.blank and names:
        raise UsageError("--blank casts a ballot that ranks nobody; give it without candidate names")
    if not args.blank and not names:
        # A ballot cannot be taken back: an empty ranking must be asked for, not left out by mistake.
        raise UsageError("give the candidates' names, best first (or --blank for a ballot that ranks nobody)")
    common.load_key_file(args.voter_key_file, "--voter-key-file")
    client = _client(args)
    config = _config(client, election_id)
    ranking = ranking_from_names(config, names)  # before any password is asked for
    if len(ranking) != len(config.candidates) and not config.allow_truncation:
        # Also before the password: the ballot could not be built anyway.  (The message says how many
        # names are wanted, never which were given.)
        raise CliError(
            f"this election wants every one of its {len(config.candidates)} candidates ranked: "
            "a shorter ranking (and --blank) cannot be cast in it"
        )
    voter = Voter(client, _voter_key(args)[0])
    return _step_output(args, election_id, voter.cast(election_id, ranking))


def _verify_vote(args: argparse.Namespace) -> int:
    election_id = _election_id(args)
    names = _names(args, args.expect, args.expect_file)
    common.load_key_file(args.voter_key_file, "--voter-key-file")
    client = _client(args)
    expected = ranking_from_names(_config(client, election_id), names) if names else None
    voter = Voter(client, _voter_key(args)[0])
    check = voter.check(election_id, expected=expected)
    obj = dict(check.to_obj(), election_id=election_id.hex())
    lines = [f"status of the election: {safe_text(check.status)}"]
    problem: Optional[str] = None
    if not check.on_chain:
        problem = "no ballot of this key is on the chain"
    else:
        lines.append(f"your ballot is on the chain: ballot number {check.ballot_index}")
        if check.tx_id is not None:
            lines.append(f"transaction {check.tx_id.hex()}")
        if not check.result_published:
            lines.append("there is no result yet")
        elif check.included_in_result:
            lines.append(f"the result counts {check.ballots_in_result} ballot(s), yours among them")
        else:
            problem = "the published result does not cover this ballot"
        if check.spoiled:
            problem = "the ballot was opened and did not hold a ranking this election accepts"
        elif check.matches is False:
            problem = "the ballot was opened and holds another ranking than the one expected"
        elif check.matches:
            lines.append("it was opened and holds the ranking you expected")
    emit(args, obj, lines)
    if problem is not None:
        raise CliError(problem)
    return EXIT_OK


def _tally_result(stored: dict[str, Any]) -> TallyResult:
    """The tally inside a stored result, as the object :func:`medivote.tally.report.explain` takes."""
    tally = stored["tally"]
    return TallyResult(
        rule=tally["rule"],
        n_candidates=tally["n_candidates"],
        ballots=tally["ballots"],
        winner=tally["winner"],
        ranking=tuple(tally["ranking"]),
        pairwise=tuple(tuple(row) for row in tally["pairwise"]),
        condorcet_winner=tally["condorcet_winner"],
        irv_winner=tally["irv_winner"],
        winners_agree=tally["winners_agree"],
        tie_broken=tally["tie_broken"],
        details=tally["details"],
    )


def _result(args: argparse.Namespace) -> int:
    client = _client(args)
    election_id = _election_id(args)
    config = _config(client, election_id)
    status, result, failure = verified_result(client, election_id)
    if result is None:
        reason = failure.get("reason") if failure is not None else None
        if status == schema.STATUS_FAILED:
            raise CliError(f"the election failed and has no result ({safe_text(reason)})")
        raise CliError(f"the election has no result yet (stored status: {safe_text(status)})")
    names = list(config.candidates)
    winner = result.get("winner")
    winner_name = names[winner] if isinstance(winner, int) and not isinstance(winner, bool) and 0 <= winner < len(names) else None
    explanation = None
    lines = [
        f"election: {election_id.hex()}",
        f"title:    {safe_text(config.title)}",
        f"winner:   {safe_text(winner_name) if winner_name is not None else 'nobody (no ballot expresses a preference)'}",
        f"ballots:  {result.get('ballots')} cast, {result.get('counted')} counted, {result.get('spoiled')} spoiled",
        f"rule:     {safe_text(result.get('rule'))}",
    ]
    if args.report:
        try:
            explained = explain(_tally_result(result), names)
            explanation = explained.to_obj()
            lines = [safe_text(line, escape_backslash=False) for line in explained.to_text().splitlines()]
        except (MediVoteError, KeyError, TypeError, ValueError, IndexError, AttributeError):
            raise CliError("the stored result is not in a form this version can explain; run without --report") from None
    emit(
        args,
        {
            "candidates": names,
            "election_id": election_id.hex(),
            "explanation": explanation,
            "result": result,
            "status": status,
            "winner": winner_name,
        },
        lines,
    )
    return EXIT_OK


# -- registration ----------------------------------------------------------------------

_NODE_REFUSES = (
    "a node whose answers do not verify against the genesis document (a block the validators did not commit, "
    "a state value without a valid proof), an address that is not http://HOST:PORT, and an election the node does not show"
)


def register(subparsers: Subparsers) -> None:
    commands = add_group(
        subparsers,
        "election",
        "run an election against a node: create, key ceremony, roll, vote, decrypt, result",
        "Run an election against a node, one role and one step at a time.  Every command checks what the node "
        "says against the genesis document and is safe to repeat: it sends nothing that is already on the chain.  "
        "An election closes by itself at its closing time; there is no close command.",
    )

    create = add_command(
        commands, "create", _create, "administrator: put an election definition on the chain",
        "Send the election definition in --config (JSON, as medivote.protocol.election.ElectionConfig.to_obj() "
        "writes it) to the chain, signed with an administrator's key.  The election's id is the hash of the definition.",
        writes="nothing on disk; one election_create transaction on the chain, unless the election is there already.",
        refuses="a definition that is not valid or is for another chain, a key that is not an administrator of the chain, "
        "an election whose ballots or decryption shares would cost more work than a block of this chain may "
        f"(it could never be counted; the message says what to change); {_NODE_REFUSES}.",
        json_keys=_STEP_KEYS,
    )  # fmt: skip
    _node_options(create)
    create.add_argument("--config", required=True, metavar="FILE", help="the election definition, JSON")
    create.add_argument("--key-file", required=True, metavar="KEYFILE", help="an administrator's key file (kind admin)")
    add_password_option(create)

    status = add_command(
        commands, "status", _status, "where an election stands",
        "Show an election's definition and progress, read with proofs from the node.",
        writes="nothing.",
        refuses=f"{_NODE_REFUSES}.",
        json_keys={
            "ballot_mode": "encrypted_ranking or pairwise",
            "ballots": "ballots accepted so far",
            "candidates": "the candidates' names, in the election's order",
            "ceremony_complete": "true once the trustees' key ceremony is complete",
            "closes_at_ms": "closing time, milliseconds since 1970",
            "election_id": "the election, hex",
            "failure": "null, or the failure record of a failed election",
            "height": "the block this was read at",
            "opens_at_ms": "opening time, milliseconds since 1970",
            "rings": "number of voter rings (0 until the ring seed exists)",
            "roll_count": "voters on the roll",
            "roll_sealed": "true once the roll is sealed",
            "status": "setup, ready, open, closed, tallied or failed, at that block's time",
            "tally_rule": "the counting rule",
            "threshold": "how many trustees decrypt",
            "time_ms": "that block's time",
            "title": "the election's title",
            "trustees": "number of trustees",
        },
    )  # fmt: skip
    _node_options(status)
    _election_option(status)

    step = add_command(
        commands, "trustee-step", _trustee_step, "trustee: do the next thing this trustee owes",
        "Do the one next thing this trustee owes the election and say what it was: a step of the key ceremony "
        "(commitment hash, commitment, sealed shares, a complaint about a bad share, the proof of its share), its part "
        "of the ring seed, or its decryption shares.  Run it again until it says there is nothing to do.  "
        "With --dry-run it only says what the next step would be.  "
        "BACK UP THE STATE FILE as soon as the first step has run, and keep its password: once this trustee's "
        "commitment hash is on the chain the file cannot be made again, and without it the trustee cannot finish "
        "the key ceremony (the election then fails) or decrypt.  A copy made after the first step is enough for "
        "every later one.  Decryption shares go out in transactions that each cost at most half of the chain's "
        "work limit for a block.",
        writes="the state file --state-file (encrypted, mode 0600, replaced atomically): created before the first "
        "transaction and updated when the shares are made and when the trustee's share is known; "
        "its lock, the empty file named like the state file with .lock added (mode 0600): made, if it is not there, "
        "by a run without --dry-run once the keys are open, even one that then fails, and never removed; "
        "and at most one step's transactions on the chain.",
        refuses="to go on without the state file once this trustee's commitment hash is on the chain, a state file "
        "whose commitment is not the one on the chain (it never publishes a second commitment or other shares), a state "
        f"file of another election or seat, keys that are not this election's trustee; {_NODE_REFUSES}.",
        json_keys=_STEP_KEYS,
    )  # fmt: skip
    _trustee_options(step)
    step.add_argument("--dry-run", action="store_true", help="say what the next step would be; send and write nothing")

    registration = add_command(
        commands, "registration", _registration, "voter: write the roll entry the registrar needs",
        "Write this voter key's roll entry for one election to --out: the public key and a proof that the voter "
        "holds the secret key, valid for this election only.  Needs no node.",
        writes="the new file --out (JSON, holds nothing secret); never replaces a file.",
        refuses="a key file that is not a voter key, an existing --out, an election id that is not 64 hex digits.",
        json_keys={"election_id": "the election, hex", "out": "the file written", "public": "the voter's public key, hex"},
    )  # fmt: skip
    _election_option(registration)
    registration.add_argument("--voter-key-file", required=True, metavar="KEYFILE", help="the voter's key file (kind voter)")
    registration.add_argument("--out", required=True, metavar="FILE", help="where to write the roll entry")
    add_password_option(registration)

    roll_add = add_command(
        commands, "roll-add", _roll_add, "registrar: add voters' roll entries",
        "Add roll entries (files written by 'election registration', each one entry or a list of entries) to the "
        "election's roll.  Every proof is checked first; entries already on the roll are skipped.",
        writes="nothing on disk; roll_add transactions for the entries that are missing (100 keys each; fewer where "
        "that many would cost more than half of the chain's work limit for a block).",
        refuses=f"an entry whose proof is not valid for this election, a sealed roll, a key that is not the election's registrar; {_NODE_REFUSES}.",
        json_keys=_STEP_KEYS,
    )  # fmt: skip
    _node_options(roll_add)
    _election_option(roll_add)
    roll_add.add_argument("--key-file", required=True, metavar="KEYFILE", help="the registrar's key file (kind registrar)")
    roll_add.add_argument("entries", nargs="+", metavar="ENTRY_FILE", help="roll entry files")
    add_password_option(roll_add)

    roll_seal = add_command(
        commands, "roll-seal", _roll_seal, "registrar: seal the roll",
        "Seal the roll as it is on the chain: no voter can be added afterwards.  Give --count to seal only if "
        "the roll has exactly that many voters.",
        writes="nothing on disk; one roll_seal transaction, unless the roll is sealed already.",
        refuses=f"a roll with fewer than 2 voters or with another number than --count, a key that is not the election's registrar; {_NODE_REFUSES}.",
        json_keys=_STEP_KEYS,
    )  # fmt: skip
    _node_options(roll_seal)
    _election_option(roll_seal)
    roll_seal.add_argument("--key-file", required=True, metavar="KEYFILE", help="the registrar's key file (kind registrar)")
    roll_seal.add_argument("--count", type=int, default=None, metavar="N", help="seal only if the roll has exactly N voters")
    add_password_option(roll_seal)

    vote = add_command(
        commands, "vote", _vote, "voter: cast a ranking, given as candidate names",
        "Cast a ballot: the candidates' names in order of preference, best first, as arguments or one a line in "
        "--ranking-file (arguments can be seen by other users of this machine while the command runs).  The ballot is "
        "sealed to the election's key and signed anonymously among the voter's ring.  A key votes once and a ballot "
        "cannot be taken back: if this key's ballot is on the chain already, nothing is sent, whatever the ranking.  "
        "The ranking is never printed.",
        writes="nothing on disk; one ballot_cast transaction, unless this key's ballot is on the chain already.",
        refuses="an empty ranking without --blank, a name that is not a candidate or is given twice, a short ranking where the election wants a complete "
        f"one, a key that is not on the roll, an election that has no rings yet or is not open; {_NODE_REFUSES}.",
        json_keys=_STEP_KEYS,
    )  # fmt: skip
    _node_options(vote)
    _election_option(vote)
    vote.add_argument("--voter-key-file", required=True, metavar="KEYFILE", help="the voter's key file (kind voter)")
    vote.add_argument("--ranking-file", default=None, metavar="FILE", help="read the ranking from FILE, one candidate name a line, best first")
    vote.add_argument("--blank", action="store_true", help="cast a ballot that ranks nobody (only where the election allows short rankings)")
    vote.add_argument("candidates", nargs="*", metavar="CANDIDATE", help="candidate names, best first")
    add_password_option(vote)

    verify = add_command(
        commands, "verify-vote", _verify_vote, "voter: is my ballot on the chain and counted?",
        "Check, with proofs, that a ballot of this voter key is on the chain and, once there is a result, that the "
        "result's ballot count covers it.  With --expect (candidate names, best first) or --expect-file, and in an "
        "election that opens its ballots (encrypted_ranking), also that the ballot opened to that ranking.  "
        "Exit status 1 if the ballot is missing, not counted, spoiled or holds another ranking.",
        writes="nothing.",
        refuses=f"a key file that is not a voter key, a name that is not a candidate; {_NODE_REFUSES}.",
        json_keys={
            "ballot_index": "the ballot's number in the election, or null",
            "ballots_in_result": "the result's ballot count, or null while there is no result",
            "election_id": "the election, hex",
            "included_in_result": "true if the result's count covers the ballot; null if unknown yet",
            "matches": "true or false if --expect was given and the ballot was opened; else null",
            "on_chain": "true if a ballot of this key was accepted",
            "result_published": "true once the election is tallied",
            "spoiled": "false or true once the ballot was opened (encrypted_ranking only); else null",
            "status": "the election's stored status",
            "tx_id": "the transaction that carried the ballot, hex, or null",
        },
    )  # fmt: skip
    _node_options(verify)
    _election_option(verify)
    verify.add_argument("--voter-key-file", required=True, metavar="KEYFILE", help="the voter's key file (kind voter)")
    verify.add_argument("--expect", nargs="+", default=[], metavar="CANDIDATE", help="the ranking the ballot should hold, best first")
    verify.add_argument("--expect-file", default=None, metavar="FILE", help="read that ranking from FILE, one name a line")
    add_password_option(verify)

    decrypt = add_command(
        commands, "decrypt", _decrypt, "trustee: publish this trustee's decryption shares",
        "Publish this trustee's decryption shares for a closed election: one share, with its proof, for every "
        "position that it has not covered yet.  The points it decrypts are read with proofs from a state at or after "
        "the block that closed the election, never taken on the node's word.  The shares go out in as many "
        "transactions as it takes for each to cost at most half of the chain's work limit for a block.",
        writes="the state file --state-file only if it has to be brought up to date, and, if the election is closed, "
        "its lock, the empty file named like the state file with .lock added (mode 0600, never removed); "
        "decrypt_share transactions on the chain.",
        refuses="an election that is not closed (it waits), a state file that is missing or whose share is not this "
        f"trustee's share of the election key; {_NODE_REFUSES}.",
        json_keys=_STEP_KEYS,
    )  # fmt: skip
    _trustee_options(decrypt)

    result = add_command(
        commands, "result", _result, "the result of an election, with --report in plain words",
        "Show the result of a tallied election, read with proofs.  With --report the text is the explanation "
        "written for voters (medivote.tally.report).",
        writes="nothing.",
        refuses=f"an election that has no result yet or has failed (exit status 1); {_NODE_REFUSES}.",
        json_keys={
            "candidates": "the candidates' names, in the election's order",
            "election_id": "the election, hex",
            "explanation": "null unless --report was given; then medivote.tally.report.explain(...).to_obj()",
            "result": "the stored result (docs/TRANSACTIONS.md): ballots, counted, spoiled, pairwise, tally, tie_seed, winner, ...",
            "status": "tallied",
            "winner": "the winner's name, or null if no ballot expresses a preference",
        },
    )  # fmt: skip
    _node_options(result)
    _election_option(result)
    result.add_argument("--report", action="store_true", help="explain the result in plain words")
