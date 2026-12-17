"""``medivote audit``: export an election's public record from a block store and re-check it.

``audit export`` reads a block store (read-only) and the genesis document,
replays the blocks and writes the transcript of one election: every block
from the first to the one that finished the election, with its commit, and
proofs of the chain's own record of the election.

``audit verify`` takes such a file and a genesis document and re-checks the
chain and the election from them alone (:func:`medivote.audit.audit_chain`,
which calls nothing of the node or the chain code).  It prints every check
with pass or fail and its reason, and exits 0 only when every check passed.
The second line it prints is the hash of the genesis document the verdict
was reached under; ``--genesis-hash`` makes it insist on a hash the caller
has from elsewhere.

Neither command takes a password or any secret: everything they read is
public.
"""

from __future__ import annotations

import argparse
import os

from ..audit import ChainAuditReport, ChainTranscript, audit_chain
from ..audit.chain_audit import DEFAULT_MAX_CHAIN_TRANSCRIPT_BYTES
from ..codec import canonical_loads
from ..errors import MediVoteError
from .common import (
    EXIT_OK,
    CliError,
    Subparsers,
    add_command,
    add_group,
    emit,
    load_genesis,
    safe_text,
    write_new_file,
)

_MAX_GENESIS_BYTES = 1024 * 1024

_EXPORT_JSON = {
    "blocks": "how many blocks the transcript holds (heights 1 to this number)",
    "bytes": "the size of the transcript file",
    "election_id": "the election, 64 hex digits",
    "finished": "true if the election was tallied or had failed at the last block exported",
    "out": "the file that was written",
}
_VERIFY_JSON = {
    "checks": "every check in order: name, passed, skipped and detail (the reason)",
    "election_id": "the election the transcript is about, 64 hex digits",
    "failure_reason": "for an election that failed: why (as the audit worked it out), else null",
    "finished_height": "the block that finished the election, or null",
    "genesis_hash": "the hash of the genesis document the verdict was reached under (null: the document was unusable)",
    "height": "the last block of the transcript",
    "outcome": "tallied, failed, setup or closed (not finished), or null if the election is not in the blocks",
    "published": "the result the chain's state holds, as proven, or null",
    "recomputed": "the result the audit computed itself, in the same layout, or null",
    "scope": "for an election that failed: what the verdict covers and what it does not; else null",
    "verdict": "verified (exit status 0), failed or incomplete (exit status 1)",
}


def _read(path: str, limit: int, what: str) -> bytes:
    """The bytes of a regular file of at most ``limit`` bytes; ``CliError`` otherwise."""
    if not os.path.isfile(path):
        raise CliError(f"there is no {what} file {path!r}")
    with open(path, "rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise CliError(f"{path!r} is larger than the {limit} bytes a {what} may have")
    return data


def _export(args: argparse.Namespace) -> int:
    # The exporter needs the chain code; the verifier below does not, so it is imported here.
    from ..election import parse_election_id
    from ..election.export import export_election
    from .cmd_store import open_existing_store

    election_id = parse_election_id(args.election)
    genesis = load_genesis(args.genesis)
    if os.path.lexists(args.out):
        raise CliError(f"{args.out!r} already exists; nothing was written")
    with open_existing_store(args.store, genesis) as store:
        try:
            transcript = export_election(store.iter_blocks(1), genesis, election_id)
        except MediVoteError as exc:
            raise CliError(f"the election could not be exported from {args.store!r}: {exc}") from exc
    data = transcript.encode()
    write_new_file(args.out, data)
    finished = transcript.result_proof is not None or _is_failed(transcript)
    summary = {
        "blocks": len(transcript.blocks),
        "bytes": len(data),
        "election_id": election_id.hex(),
        "finished": finished,
        "out": args.out,
    }
    lines = [
        f"election: {election_id.hex()}",
        f"blocks: 1 to {len(transcript.blocks)}",
        f"wrote: {safe_text(args.out)} ({len(data)} bytes)",
    ]
    if not finished:
        lines.append("note: the election is not finished; an audit of this file will be incomplete")
    emit(args, summary, lines)
    return EXIT_OK


def _is_failed(transcript: ChainTranscript) -> bool:
    proof = transcript.meta_proof
    try:
        meta = canonical_loads(bytes.fromhex(proof["value"])) if proof is not None else None
    except (MediVoteError, ValueError, TypeError, KeyError):
        return False
    return isinstance(meta, dict) and meta.get("status") == "failed"


def _report_lines(report: ChainAuditReport, pinned: bool = False) -> list[str]:
    """One line per check, whatever a reason holds: a reason quotes the file and is escaped.

    The verdict is followed by the genesis document it was reached under: a
    file and a genesis document made up together verify like any other, so
    "verified" is never printed without saying under which genesis.
    """
    lines = [f"verdict: {report.verdict}"]
    if report.genesis_hash is not None:
        how = (
            "the hash given with --genesis-hash"
            if pinned
            else "NOT compared with anything: the verdict holds only for the chain with this "
            "genesis hash, so check it against the hash the election authority published"
        )
        lines.append(f"genesis: {report.genesis_hash.hex()} ({how})")
    if report.outcome is not None:
        reason = f" ({safe_text(report.failure_reason)})" if report.failure_reason else ""
        lines.append(f"election: {safe_text(report.outcome)}{reason}, chain height {report.height}")
    if report.election_id is not None:
        lines.append(f"election id: {report.election_id.hex()}")
    if report.scope is not None:
        lines.append(f"scope: {safe_text(report.scope)}")
    for check in report.checks:
        mark = "pass" if check.passed else ("skip" if check.skipped else "FAIL")
        lines.append(f"{mark} {safe_text(check.name)}: {safe_text(check.detail)}")
    return lines


def _genesis_hash_option(value: object) -> bytes | None:
    """The hash given with ``--genesis-hash``: 64 lower-case hex digits, or ``CliError``."""
    if value is None:
        return None
    text = str(value)
    if len(text) != 64 or any(char not in "0123456789abcdef" for char in text):
        raise CliError("--genesis-hash takes the 64 lower-case hex digits of a genesis hash")
    return bytes.fromhex(text)


def _verify(args: argparse.Namespace) -> int:
    expected = _genesis_hash_option(getattr(args, "genesis_hash", None))
    genesis_bytes = _read(args.genesis, _MAX_GENESIS_BYTES, "genesis")
    try:
        genesis = canonical_loads(genesis_bytes, _MAX_GENESIS_BYTES)
    except MediVoteError as exc:
        raise CliError(f"{args.genesis!r} is not a genesis document: {exc}") from exc
    data = _read(args.transcript, DEFAULT_MAX_CHAIN_TRANSCRIPT_BYTES, "transcript")
    try:
        transcript = ChainTranscript.decode(data)
    except MediVoteError as exc:
        raise CliError(f"{args.transcript!r} is not an audit transcript: {exc}") from exc
    except (MemoryError, RecursionError) as exc:
        raise CliError(
            f"{args.transcript!r} is too large or too deeply nested to read ({type(exc).__name__})"
        ) from exc
    report = audit_chain(transcript, genesis, expected_genesis_hash=expected)
    emit(args, report.to_obj(), _report_lines(report, pinned=expected is not None))
    if report.ok:
        return EXIT_OK
    failures = report.failures()
    if failures:
        first = failures[0]
        raise CliError(
            f"the audit failed: {len(failures)} of {len(report.checks)} checks failed, "
            f"first {first.name}: {safe_text(first.detail)}"
        )
    skipped = [check for check in report.checks if check.skipped]
    reason = f"{skipped[0].name}: {safe_text(skipped[0].detail)}" if skipped else "nothing to check"
    raise CliError(f"the audit is incomplete, nothing is verified: {reason}")


def register(subparsers: Subparsers) -> None:
    """Add the ``audit`` group."""
    commands = add_group(
        subparsers,
        "audit",
        "export an election's public record and re-check it independently",
        "Export the public record of one election from a block store, and re-check an exported "
        "record against the genesis document alone: the chain's commits, the key ceremony, the "
        "roll, the ring seed, every ballot, the decryption and the count.  See docs/AUDIT.md.",
    )
    export = add_command(
        commands,
        "export",
        _export,
        "write the audit transcript of one election from a block store",
        "Verify a block store, replay its blocks from the genesis document and write the transcript "
        "of one election: the blocks up to the one that finished it, their commits, and proofs of "
        "the chain's record of the election and of its result.  Only blocks and the genesis "
        "document are read, never a node's state database.",
        writes="the transcript file OUT (created new; public data only).  Nothing in the block store.",
        refuses="an OUT that already exists; a store that does not verify, is of another chain or "
        "does not hold the election; an election id that is not 64 lower-case hex digits.",
        json_keys=_EXPORT_JSON,
    )
    export.add_argument("--store", required=True, metavar="DIR", help="the block store directory (opened read-only)")
    export.add_argument("--genesis", required=True, metavar="FILE", help="the chain's genesis document")
    export.add_argument("--election", required=True, metavar="ID", help="the election id, 64 hex digits")
    export.add_argument("--out", required=True, metavar="FILE", help="the transcript file to create")

    verify = add_command(
        commands,
        "verify",
        _verify,
        "re-check an election from its audit transcript and the genesis document",
        "Re-check everything from the transcript and the genesis document alone and print every "
        "check with pass or fail and its reason.  The exit status is 0 only if every check "
        "passed (verdict 'verified'); a failed check, or an election that is not finished "
        "(verdict 'incomplete'), is exit status 1 after the checks are printed.  An election "
        "that failed and is recorded as failed for the right reason verifies, with a 'scope' "
        "line that says what that covers (there is no result).  Get the genesis document from "
        "somewhere you trust: it is the only thing the audit takes on trust.  The hash of the "
        "document used is printed on the second line; a verdict says nothing about a chain with "
        "another genesis hash.  Give --genesis-hash to have any other document refused.",
        writes="nothing.",
        refuses="a file that is not a version 2 transcript (a version 1 file holds no blocks); "
        "a genesis file that is not canonical JSON; with --genesis-hash, a genesis document "
        "with another hash.",
        json_keys=_VERIFY_JSON,
    )
    verify.add_argument("transcript", metavar="FILE", help="the transcript written by 'audit export'")
    verify.add_argument("--genesis", required=True, metavar="FILE", help="the chain's genesis document")
    verify.add_argument(
        "--genesis-hash",
        metavar="HEX",
        help="the genesis hash you know the chain by (64 hex digits): another document fails the audit",
    )
