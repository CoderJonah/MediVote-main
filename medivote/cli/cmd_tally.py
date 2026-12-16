"""``medivote tally``: count a file of plaintext rankings, offline, under any rule.

This is the way to see how the counting rule changes an outcome before an
election fixes its rule: count the same ballots under ``irv`` and under
``condorcet_irv`` and compare.  Every run prints the rule's winner, the
pairwise table, whether some candidate beats every other head to head (the
Condorcet winner) and whether instant runoff elects that candidate.

It uses ``medivote.tally.tally``, the function the chain uses, and nothing
else; docs/TALLY_RULES.md says exactly what each rule counts.

The ballots file
----------------
UTF-8 text (a byte order mark at the start is ignored), one ballot per line,
most preferred first, candidates separated by ``>``::

    # 2026 board election, precinct 4
    Alice > Bob > Carol
    Carol > Bob          # a truncated ranking: Alice is left unranked
    2 > 1 > 3            # numbers count from 1, in the order of --candidates

A candidate is written as its name exactly as given to ``--candidates``
(spaces around it are ignored) or as its number, 1 for the first name.
Names made only of digits are refused, so a number is never ambiguous.
``#`` starts a comment; empty lines are skipped (a blank ballot cannot be
written in this format).  A line that names an unknown candidate, the same
candidate twice, or nothing between two ``>`` makes the whole count fail
with the line's number: ballots are never dropped silently.

Ties need a seed (``--seed HEX``).  In an election it comes from the chain;
offline, use the seed of the election you are re-counting, or
``--allow-unseeded`` to accept the fixed public order, which favours no one
in particular but is known in advance.

JSON output is ``{"candidates": [names], "result": TallyResult.to_obj()}``;
inside ``result`` candidates are indices counted from 0.
"""

from __future__ import annotations

import argparse
from typing import Any

from ..codec import from_hex
from ..errors import EncodingError, TallyError
from ..tally import MAX_CANDIDATES, MIN_CANDIDATES, RULES, TallyResult, rule_needs_rankings, tally
from ..tally.rules import DEFAULT_RULE
from .common import (
    EXIT_OK,
    CliError,
    Subparsers,
    UsageError,
    add_command,
    add_group,
    emit,
    safe_text,
)

MAX_BALLOT_FILE_BYTES = 256 * 1024 * 1024
MAX_SEED_BYTES = 1024
MAX_NAME_CHARS = 200

RULE_SUMMARIES: dict[str, str] = {
    "condorcet_irv": "the candidate who beats every other head to head, else instant runoff (the default)",
    "irv": "instant runoff: eliminate the candidate with the fewest first choices until one has a majority",
    "ranked_pairs": "Tideman: lock in the strongest head-to-head wins first, skipping any that would close a cycle",
    "schulze": "Schulze: compare candidates by their strongest chains of head-to-head wins",
    "minimax": "the candidate whose worst head-to-head defeat is the smallest",
    "copeland": "head-to-head victories minus defeats",
    "borda": "Borda count: a point for every candidate ranked below",
}


def parse_candidates(text: str) -> list[str]:
    """The names in ``--candidates``: comma separated, distinct, not empty, not all digits."""
    names = [name.strip() for name in text.split(",")]
    if not MIN_CANDIDATES <= len(names) <= MAX_CANDIDATES:
        raise UsageError(f"--candidates needs between {MIN_CANDIDATES} and {MAX_CANDIDATES} names separated by commas")
    for name in names:
        if not name:
            raise UsageError("--candidates has an empty name")
        if len(name) > MAX_NAME_CHARS:
            raise UsageError(f"a candidate name is longer than {MAX_NAME_CHARS} characters")
        if name.isdigit():
            raise UsageError(f"candidate name {name!r} is a number; numbers are how ballots refer to positions")
        if ">" in name or "#" in name:
            raise UsageError(f"candidate name {name!r} contains '>' or '#', which the ballots file gives a meaning")
    if len(set(names)) != len(names):
        raise UsageError("--candidates names the same candidate twice")
    return names


def parse_ballot(line: str, index_of: dict[str, int], n: int, where: str) -> tuple[int, ...]:
    """One ballot line (comment already removed, not empty) as a ranking of indices."""
    ranking: list[int] = []
    for token in line.split(">"):
        name = token.strip()
        if not name:
            raise CliError(f"{where}: nothing between two '>' (or a '>' at the start or the end)")
        if name in index_of:
            candidate = index_of[name]
        elif name.isascii() and name.isdigit() and len(name) <= 3 and 1 <= int(name) <= n:
            candidate = int(name) - 1
        else:
            raise CliError(f"{where}: {name[:MAX_NAME_CHARS]!r} is not a candidate")
        if candidate in ranking:
            raise CliError(f"{where}: {name!r} is ranked twice")
        ranking.append(candidate)
    return tuple(ranking)


def read_ballots(path: str, names: list[str]) -> list[tuple[int, ...]]:
    """Every ballot in the file, in order.  Raises :class:`CliError` naming the file and line."""
    index_of = {name: index for index, name in enumerate(names)}
    ballots: list[tuple[int, ...]] = []
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_BALLOT_FILE_BYTES + 1)
    except OSError as exc:
        raise CliError(f"could not read the ballots file {path!r}: {exc.strerror or exc}") from None
    if len(data) > MAX_BALLOT_FILE_BYTES:
        raise CliError(f"the ballots file {path!r} is larger than {MAX_BALLOT_FILE_BYTES} bytes")
    try:
        text = data.decode("utf-8-sig")  # some editors put a byte order mark first; it is not a name
    except UnicodeDecodeError:
        raise CliError(f"the ballots file {path!r} is not UTF-8 text") from None
    for number, raw in enumerate(text.split("\n"), start=1):
        line = raw.split("#", 1)[0].strip()
        if line:
            ballots.append(parse_ballot(line, index_of, len(names), f"{path!r}, line {number}"))
    return ballots


def _name(names: list[str], candidate: int | None) -> str:
    return "(none)" if candidate is None else safe_text(names[candidate])


def _table(names: list[str], matrix: tuple[tuple[int, ...], ...]) -> list[str]:
    """The pairwise matrix as an aligned table: row preferred to column."""
    labels = [safe_text(name) for name in names]
    first = max(len(label) for label in labels)
    widths = [max(len(labels[j]), *(len(str(matrix[i][j])) for i in range(len(names)))) for j in range(len(names))]
    lines = ["  " + " " * first + "".join("  " + labels[j].rjust(widths[j]) for j in range(len(names)))]
    for i, label in enumerate(labels):
        cells = ("-" if i == j else str(matrix[i][j]) for j in range(len(names)))
        lines.append("  " + label.ljust(first) + "".join("  " + cell.rjust(widths[j]) for j, cell in enumerate(cells)))
    return lines


def _agreement(result: TallyResult) -> str:
    if result.condorcet_winner is None:
        return "not applicable (there is no Condorcet winner)"
    if result.irv_winner is None:
        return "not applicable (instant runoff has no winner)"
    return "yes" if result.winners_agree else "NO: instant runoff elects a different candidate"


def _lines(names: list[str], result: TallyResult, seeded: bool) -> list[str]:
    lines = [
        f"rule: {result.rule}",
        "candidates: " + ", ".join(f"{index} {safe_text(name)}" for index, name in enumerate(names, start=1)),
        f"ballots: {result.ballots}",
        f"winner: {_name(names, result.winner)}",
        "ranking: " + (" > ".join(_name(names, c) for c in result.ranking) if result.ranking else "(none)"),
        f"condorcet winner: {_name(names, result.condorcet_winner)}",
        f"instant-runoff winner: {_name(names, result.irv_winner)}",
        f"instant runoff agrees with the condorcet winner: {_agreement(result)}",
        "tie-break order decided something: " + ("yes" if result.tie_broken else "no"),
        "tie-break seed: " + ("given" if seeded else "none (--allow-unseeded: the fixed public order)"),
        "pairwise (ballots preferring the row's candidate to the column's):",
        *_table(names, result.pairwise),
    ]
    if result.winner is None:
        lines.append("note: no ballot prefers anyone to anyone, so there is no winner")
    return lines


def _run(args: argparse.Namespace) -> int:
    names = parse_candidates(args.candidates)
    if args.seed is None and not args.allow_unseeded:
        raise UsageError("give --seed HEX (the tie-break seed) or --allow-unseeded")
    seed = b""
    if args.seed is not None:
        try:
            seed = from_hex(args.seed)
        except EncodingError:
            raise UsageError("--seed must be lower-case hex") from None
        if not 1 <= len(seed) <= MAX_SEED_BYTES:
            raise UsageError(f"--seed must be between 1 and {MAX_SEED_BYTES} bytes of hex")
    ballots = read_ballots(args.ballots, names)
    try:
        result = tally(
            args.rule, len(names), rankings=ballots, tie_seed=seed, allow_unseeded=bool(args.allow_unseeded)
        )
    except TallyError as exc:
        raise CliError(f"the ballots could not be counted: {exc}") from exc
    obj: dict[str, Any] = {"candidates": names, "result": result.to_obj()}
    emit(args, obj, _lines(names, result, bool(seed)))
    return EXIT_OK


def _rules(args: argparse.Namespace) -> int:
    rows = [
        {
            "default": rule == DEFAULT_RULE,
            "needs": "rankings" if rule_needs_rankings(rule) else "pairwise matrix",
            "rule": rule,
            "summary": RULE_SUMMARIES[rule],
        }
        for rule in RULES
    ]
    width = max(len(rule) for rule in RULES)
    emit(
        args,
        {"rules": rows},
        [f"{row['rule']:<{width}}  needs {row['needs']:<15}  {row['summary']}" for row in rows],
    )
    return EXIT_OK


def register(subparsers: Subparsers) -> None:
    """Add the ``tally`` group."""
    commands = add_group(
        subparsers,
        "tally",
        "count plaintext rankings offline under any rule",
        "Count a file of rankings with the same code the chain uses.  See docs/TALLY_RULES.md.",
    )
    run = add_command(
        commands,
        "run",
        _run,
        "count a ballots file and print the winner and the pairwise table",
        "Count a file of rankings under one rule and print the winner, the pairwise table, the "
        "Condorcet winner if there is one, the instant-runoff winner, and whether the two differ.  "
        "The file is UTF-8 text with one ballot per line, most preferred first, candidates separated "
        "by '>' and written as a name from --candidates or as a number from 1; '#' starts a comment "
        "and empty lines are skipped.  Run it once per rule to see how the rule changes the outcome.",
        writes="nothing.",
        refuses="to count without a tie-break seed unless --allow-unseeded is given (an empty --seed "
        "is refused too, and the two options exclude each other); a ballots file with any line it "
        "cannot read (an unknown candidate, a candidate ranked twice, nothing between two '>'): the "
        "whole count fails with the line's number and no ballot is dropped silently; candidate names "
        "that are numbers or contain '>' or '#'.",
        json_keys={
            "candidates": "the names from --candidates, in order",
            "result": "the tally module's TallyResult.to_obj(): ballots, condorcet_winner, details, "
            "irv_winner, n_candidates, pairwise, ranking, rule, tie_broken, winner, winners_agree; "
            "candidates are indices into 'candidates' counted from 0, null where there is none",
        },
    )
    run.add_argument("--rule", required=True, choices=RULES, help="the counting rule ('tally rules' explains each)")
    run.add_argument("--candidates", required=True, metavar="A,B,C", help="candidate names, separated by commas")
    run.add_argument("--ballots", required=True, metavar="FILE", help="the ballots file")
    seed = run.add_mutually_exclusive_group()
    seed.add_argument(
        "--seed", default=None, metavar="HEX", help="the tie-break seed, 1 to 1024 bytes in lower-case hex"
    )
    seed.add_argument(
        "--allow-unseeded",
        action="store_true",
        help="count without a seed: ties are broken in a fixed order anyone can know in advance",
    )

    add_command(
        commands,
        "rules",
        _rules,
        "list the counting rules, one line each",
        "List the counting rules 'tally run' and an election accept, one line each: the rule's name, "
        "what it is counted from, and what it does.",
        writes="nothing.",
        refuses="nothing: it only lists.",
        json_keys={"rules": "a list of {default, needs, rule, summary}, in the tally module's order"},
    )
