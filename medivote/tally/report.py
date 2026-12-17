"""Explain a counted result in plain language and as a JSON-ready object.

``explain(result, candidates, comparison=..., single_peaked=..., ties=...)``
returns an :class:`Explanation`.  Its sections, in order (``id``):

* ``result`` - the rule used, the winner, whether a tie had to be broken;
* ``agreement`` - one paragraph: are the head-to-head winner and the
  instant-runoff winner the same candidate, and if not, in which round the
  instant runoff eliminated the head-to-head winner and what that means
  (:func:`agreement_paragraph`; the facts are under ``facts["agreement"]``);
* ``pairwise`` - every head-to-head contest, as a table;
* ``irv`` - the instant runoff round by round, where each eliminated
  candidate's ballots went, exhausted ballots, and every tied elimination
  (only when the result was counted from ballots);
* ``scores`` - for the rules that score candidates;
* ``rules`` - would another rule elect someone else (with ``comparison``);
* ``median`` - the median voter check (with ``single_peaked``);
* ``ties`` - the order the seed puts the candidates in and what it decided
  (with ``ties``).

The two forms of an :class:`Explanation`:

* ``to_obj()`` - a dict of ``str`` keys, ``int``, ``bool``, ``str``, ``None``
  and lists only (no floats, no tuples), identical on every machine for
  identical input.  It carries the facts (``facts``), the wording
  (``sections``: heading, paragraphs, notes) and, for each section, the name
  of the table that belongs to it.
* ``to_text()`` - the same thing as plain text.  It is exactly
  ``render_text(to_obj())``.

:func:`render_view` and :func:`render_text` take that object back (strictly
checked, :class:`TallyError` otherwise) and lay it out.  The JavaScript module
``web/js/medivote/tallyview.mjs`` is their twin: the wording is written once,
here, and travels in the object; the tables are rebuilt from ``facts`` on each
side, and the two sides are tested to produce the same text.

Nothing here counts votes or decides anything: every figure comes from the
:class:`TallyResult` and is checked against its pairwise matrix first.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Sequence

from ..errors import TallyError
from .analysis import (
    AGREEMENT_DIFFERENT,
    AGREEMENT_NO_CONDORCET_WINNER,
    AGREEMENT_NO_PREFERENCES,
    AGREEMENT_NO_RUNOFF,
    AGREEMENT_SAME,
    PREDICTION_WINNER,
    SEARCH_EXHAUSTIVE,
    MarginSummary,
    RuleComparison,
    SinglePeakedReport,
    TieReport,
    find_condorcet_loser,
    irv_rounds,
    irv_ties,
    irv_transfers,
    result_margins,
    winner_agreement,
)
from .ballots import MAX_CANDIDATES, MIN_CANDIDATES, check_candidate_count
from .condorcet import condorcet_winner, smith_set
from .pairwise import has_preferences, validate_pairwise
from .rules import RANKING_ONLY_RULES, RULES, TallyResult

FORMAT_VERSION = 1
TITLE = "How this election was counted"
# As long as an election's definition may make a candidate's name (medivote/protocol/election.py,
# MAX_NAME_CHARS): a result that the chain can store must be one that can be explained.
MAX_NAME_LENGTH = 100
MAX_TEXT_LENGTH = 8192
MAX_SECTIONS = 16
MAX_LINES = 256
TABLES: tuple[str, ...] = ("pairwise", "irv", "scores", "rules", "peaks")
SCORE_RULES: tuple[str, ...] = ("minimax", "copeland", "borda")
# The rules that elect the candidate who wins every head-to-head contest whenever there is one.
CONDORCET_RULES: tuple[str, ...] = ("condorcet_irv", "ranked_pairs", "schulze", "minimax", "copeland")

RULE_LABELS: dict[str, str] = {
    "condorcet_irv": "head-to-head winner, otherwise instant runoff",
    "irv": "instant runoff",
    "ranked_pairs": "ranked pairs",
    "schulze": "the Schulze method",
    "minimax": "minimax",
    "copeland": "Copeland's method",
    "borda": "the Borda count",
}
_RULE_SUMMARIES: dict[str, str] = {
    "condorcet_irv": "The candidate who wins every head-to-head contest is elected; "
    "if there is no such candidate, an instant runoff decides.",
    "irv": "The candidate with the fewest votes is eliminated, round after round, "
    "until one candidate has more than half of the ballots still counting.",
    "ranked_pairs": "The head-to-head victories are confirmed from the largest down, "
    "skipping any that contradicts those already confirmed; the confirmed victories order the candidates.",
    "schulze": "Candidates are compared by the strongest chain of head-to-head victories leading from one to the other.",
    "minimax": "The candidate whose worst head-to-head defeat is the smallest is elected.",
    "copeland": "The candidate with the most head-to-head victories, less defeats, is elected.",
    "borda": "Each ballot gives a candidate one point for every candidate it ranks below them; the most points win.",
}
_SEED = "the tie-break seed (a value fixed in advance that puts the candidates in one order, used for every tie)"
_SCORE_TEXT: dict[str, str] = {
    "minimax": "A candidate's score is the number of votes against them in their worst head-to-head defeat, "
    "or 0 if nobody beats them. The lowest score wins.",
    "copeland": "A candidate's score is the number of head-to-head contests they win minus the number they lose. "
    "The highest score wins.",
    "borda": "On each ballot a candidate gets one point for every candidate ranked below them; "
    "a candidate left off a ballot gets nothing from it. The most points win.",
}


# -- small helpers ------------------------------------------------------------


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_text(value: Any, what: str, limit: int = MAX_TEXT_LENGTH) -> str:
    """A non-empty, printable, single-line string without surrounding spaces."""
    if not isinstance(value, str) or not 1 <= len(value) <= limit:
        raise TallyError(f"{what} must be a string of 1 to {limit} characters")
    if not value.isprintable() or value != value.strip():
        raise TallyError(f"{what} must be printable text without line breaks or surrounding spaces")
    return value


def check_candidate_names(candidates: Any, n: int) -> tuple[str, ...]:
    """``n`` distinct display names: printable, one line, at most ``MAX_NAME_LENGTH`` characters each."""
    if not isinstance(candidates, (list, tuple)) or len(candidates) != n:
        raise TallyError("there must be exactly one name per candidate")
    names = tuple(_check_text(name, "a candidate name", MAX_NAME_LENGTH) for name in candidates)
    if len(set(names)) != n:
        raise TallyError("two candidates have the same name")
    return names


def _some(count: int, singular: str, plural: str) -> str:
    return f"{count} {singular if count == 1 else plural}"


def _join(items: Sequence[str]) -> str:
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def _percent(part: int, whole: int) -> str:
    tenths = (2000 * part + whole) // (2 * whole)  # rounded to the nearest tenth, halves up; integers only
    return f"{tenths // 10}.{tenths % 10}%"


# -- the tables (twin of tallyview.mjs) ---------------------------------------


def _matrix_of(facts: dict[str, Any], n: int) -> tuple[tuple[int, ...], ...]:
    return validate_pairwise(facts.get("pairwise"), n)


def _candidate_of(value: Any, n: int) -> int:
    if not _is_int(value) or not 0 <= value < n:
        raise TallyError("the explanation names a candidate that does not exist")
    return int(value)


def _table_pairwise(facts: dict[str, Any], names: Sequence[str], labels: dict[str, str]) -> dict[str, Any]:
    n = len(names)
    m = _matrix_of(facts, n)
    rows: list[list[str]] = []
    for i in range(n):
        for j in range(i + 1, n):
            if m[i][j] > m[j][i]:
                outcome = f"{names[i]} wins by {m[i][j] - m[j][i]}"
            elif m[i][j] < m[j][i]:
                outcome = f"{names[j]} wins by {m[j][i] - m[i][j]}"
            else:
                outcome = "tie"
            rows.append([f"{names[i]} v {names[j]}", f"{m[i][j]} - {m[j][i]}", outcome])
    return {"columns": ["Contest", "Votes", "Result"], "rows": rows}


def _table_irv(facts: dict[str, Any], names: Sequence[str], labels: dict[str, str]) -> dict[str, Any]:
    n = len(names)
    record = facts.get("irv")
    if not isinstance(record, dict) or not isinstance(record.get("rounds"), list):
        raise TallyError("the explanation has no instant-runoff count")
    if not 1 <= len(record["rounds"]) <= n:
        raise TallyError("the explanation's instant-runoff count has too many rounds")
    rows: list[list[str]] = []
    for entry in record["rounds"]:
        if not isinstance(entry, dict):
            raise TallyError("malformed instant-runoff round")
        counts = entry.get("counts")
        if not isinstance(counts, list) or len(counts) != n:
            raise TallyError("malformed instant-runoff round")
        cells = [_number(entry.get("round"))]
        cells += ["-" if value is None else _number(value) for value in counts]
        cells += [_number(entry.get("exhausted")), _number(entry.get("threshold"))]
        out = entry.get("eliminated")
        cells.append("-" if out is None else names[_candidate_of(out, n)])
        rows.append(cells)
    return {"columns": ["Round", *names, "Exhausted", "Needed to win", "Eliminated"], "rows": rows}


def _number(value: Any) -> str:
    if not _is_int(value) or abs(value) >= 2**53:
        raise TallyError("the explanation holds a number that is not a safe integer")
    return str(value)


def _table_scores(facts: dict[str, Any], names: Sequence[str], labels: dict[str, str]) -> dict[str, Any]:
    scores = facts.get("scores")
    if not isinstance(scores, list) or len(scores) != len(names):
        raise TallyError("the explanation has no scores")
    return {"columns": ["Candidate", "Score"], "rows": [[names[c], _number(scores[c])] for c in range(len(names))]}


def _table_rules(facts: dict[str, Any], names: Sequence[str], labels: dict[str, str]) -> dict[str, Any]:
    comparison = facts.get("comparison")
    if not isinstance(comparison, dict) or not isinstance(comparison.get("groups"), list):
        raise TallyError("the explanation has no comparison of rules")
    if len(comparison["groups"]) > len(RULES):
        raise TallyError("the explanation's comparison has too many groups")
    rows: list[list[str]] = []
    for group in comparison["groups"]:
        if not isinstance(group, dict) or not isinstance(group.get("rules"), list) or len(group["rules"]) > len(RULES):
            raise TallyError("malformed group of rules")
        winner = group.get("winner")
        shown = []
        for rule in group["rules"]:
            if not isinstance(rule, str) or rule not in labels:
                raise TallyError("the explanation names an unknown rule")
            shown.append(labels[rule] + (" (used)" if rule == facts.get("rule") else ""))
        rows.append(["nobody" if winner is None else names[_candidate_of(winner, len(names))], "; ".join(shown)])
    return {"columns": ["Elects", "Counting rules"], "rows": rows}


def _table_peaks(facts: dict[str, Any], names: Sequence[str], labels: dict[str, str]) -> dict[str, Any]:
    n = len(names)
    report = facts.get("single_peaked")
    if not isinstance(report, dict):
        raise TallyError("the explanation has no single-peaked report")
    axis, counts = report.get("axis"), report.get("peak_counts")
    if not isinstance(axis, list) or not isinstance(counts, list) or len(axis) != n or len(counts) != n:
        raise TallyError("malformed single-peaked report")
    rows = [[_number(place + 1), names[_candidate_of(axis[place], n)], _number(counts[place])] for place in range(n)]
    return {"columns": ["Place on the line", "Candidate", "First choices"], "rows": rows}


_TABLE_BUILDERS = {
    "pairwise": _table_pairwise,
    "irv": _table_irv,
    "scores": _table_scores,
    "rules": _table_rules,
    "peaks": _table_peaks,
}


def _lines_of(value: Any, what: str) -> list[str]:
    if not isinstance(value, list) or len(value) > MAX_LINES:
        raise TallyError(f"{what} must be a list of at most {MAX_LINES} strings")
    return [_check_text(line, what) for line in value]


def _table_lines(table: dict[str, Any]) -> list[str]:
    columns: list[str] = table["columns"]
    rows: list[list[str]] = table["rows"]
    widths = [max([len(columns[k]), *(len(row[k]) for row in rows)]) for k in range(len(columns))]
    lines = ["  ".join(cell.ljust(widths[k]) for k, cell in enumerate(columns)).rstrip(" ")]
    lines.append("  ".join("-" * width for width in widths))
    lines.extend("  ".join(cell.ljust(widths[k]) for k, cell in enumerate(row)).rstrip(" ") for row in rows)
    return lines


def render_view(obj: Any) -> dict[str, Any]:
    """Check an ``Explanation.to_obj()`` and return what a page needs to show it.

    The result is ``{"title", "sections", "text"}``; each section is
    ``{"id", "heading", "paragraphs", "table", "notes"}`` with ``table``
    either ``None`` or ``{"columns": [...], "rows": [[...], ...]}`` of
    strings, and ``text`` is the whole explanation as plain text.

    Raises :class:`TallyError` unless ``obj`` has exactly the keys and types
    ``to_obj()`` produces.  ``facts`` is checked only as far as the tables
    read it.
    """
    keys = {"candidates", "facts", "rule_labels", "sections", "title", "version"}
    if not isinstance(obj, dict) or set(obj) != keys:
        raise TallyError("not an explanation object")
    if not _is_int(obj["version"]) or obj["version"] != FORMAT_VERSION:
        raise TallyError("unsupported explanation version")
    title = _check_text(obj["title"], "the title", MAX_NAME_LENGTH)
    if not isinstance(obj["candidates"], list) or not MIN_CANDIDATES <= len(obj["candidates"]) <= MAX_CANDIDATES:
        raise TallyError("an explanation needs between 2 and 64 candidate names")
    names = check_candidate_names(obj["candidates"], len(obj["candidates"]))
    labels = obj["rule_labels"]
    if not isinstance(labels, dict) or set(labels) != set(RULES):
        raise TallyError("an explanation needs one label per rule")
    for label in labels.values():
        _check_text(label, "a rule label", MAX_NAME_LENGTH)
    facts = obj["facts"]
    if not isinstance(facts, dict) or not all(isinstance(key, str) for key in facts):
        raise TallyError("the facts of an explanation must be an object")
    if not isinstance(obj["sections"], list) or not 1 <= len(obj["sections"]) <= MAX_SECTIONS:
        raise TallyError(f"an explanation has between 1 and {MAX_SECTIONS} sections")
    sections: list[dict[str, Any]] = []
    lines = [title, "=" * len(title)]
    for entry in obj["sections"]:
        if not isinstance(entry, dict) or set(entry) != {"heading", "id", "notes", "paragraphs", "table"}:
            raise TallyError("malformed section")
        heading = _check_text(entry["heading"], "a heading", MAX_NAME_LENGTH)
        paragraphs = _lines_of(entry["paragraphs"], "a paragraph")
        notes = _lines_of(entry["notes"], "a note")
        table: dict[str, Any] | None = None
        if entry["table"] is not None:
            if not isinstance(entry["table"], str) or entry["table"] not in _TABLE_BUILDERS:
                raise TallyError("unknown table")
            table = _TABLE_BUILDERS[entry["table"]](facts, names, labels)
        sections.append(
            {
                "heading": heading,
                "id": _check_text(entry["id"], "a section id", MAX_NAME_LENGTH),
                "notes": notes,
                "paragraphs": paragraphs,
                "table": table,
            }
        )
        lines += ["", heading, "-" * len(heading), *paragraphs]
        if table is not None:
            lines += ["", *_table_lines(table)]
        if notes:
            lines += ["", *notes]
    return {"sections": sections, "text": "\n".join(lines) + "\n", "title": title}


def render_text(obj: Any) -> str:
    """The plain-text form of an ``Explanation.to_obj()``; see :func:`render_view`."""
    text: str = render_view(obj)["text"]
    return text


# -- the explanation ----------------------------------------------------------


def _copy(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _copy(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_copy(item) for item in value]
    return value


@dataclass(frozen=True)
class Explanation:
    """What :func:`explain` returns.  Build it with :func:`explain`.

    ``facts`` holds every number the explanation uses (see :func:`explain`),
    ``sections`` the wording.  Treat both as read-only; ``to_obj()`` returns
    a fresh copy each time.
    """

    candidates: tuple[str, ...]
    facts: dict[str, Any] = field(hash=False)
    sections: tuple[dict[str, Any], ...] = field(hash=False)

    def to_obj(self) -> dict[str, Any]:
        """JSON-ready: only dicts with string keys, lists, ``str``, ``int``, ``bool`` and ``None``."""
        return {
            "candidates": list(self.candidates),
            "facts": _copy(self.facts),
            "rule_labels": dict(RULE_LABELS),
            "sections": [_copy(section) for section in self.sections],
            "title": TITLE,
            "version": FORMAT_VERSION,
        }

    def to_view(self) -> dict[str, Any]:
        """Title, sections with their tables filled in, and the text (:func:`render_view`)."""
        return render_view(self.to_obj())

    def to_text(self) -> str:
        """The explanation as plain text, ending in a newline."""
        return render_text(self.to_obj())


def _section(
    ident: str, heading: str, paragraphs: list[str], table: str | None = None, notes: list[str] | None = None
) -> dict[str, Any]:
    return {"heading": heading, "id": ident, "notes": notes or [], "paragraphs": paragraphs, "table": table}


def _checked_result(result: Any) -> dict[str, Any]:
    """Every fact taken from the result, after checking it against its own matrix."""
    if not isinstance(result, TallyResult) or not isinstance(result.details, dict):
        raise TallyError("explain needs a TallyResult")
    n = check_candidate_count(result.n_candidates)
    if not isinstance(result.rule, str) or result.rule not in RULES:
        raise TallyError("unknown tally rule")
    matrix = validate_pairwise(result.pairwise, n)
    rounds = irv_rounds(result)
    if not _is_int(result.ballots) or result.ballots < 0:
        raise TallyError("the number of ballots must be a non-negative integer")
    ranking = result.ranking
    if not isinstance(ranking, (list, tuple)) or any(not _is_int(c) for c in ranking):
        raise TallyError("the ranking must list candidate indices")
    winner = None if result.winner is None else _candidate_of(result.winner, n)
    if winner is None:
        if len(ranking) != 0:
            raise TallyError("a result without a winner has no ranking")
    elif sorted(ranking) != list(range(n)) or ranking[0] != winner:
        raise TallyError("the ranking must list every candidate once, winner first")
    champion = condorcet_winner(matrix)
    if result.condorcet_winner != champion or isinstance(result.condorcet_winner, bool):
        raise TallyError("the result's Condorcet winner does not match its pairwise matrix")
    irv_winner = None if result.irv_winner is None else _candidate_of(result.irv_winner, n)
    if rounds is None and irv_winner is not None:
        raise TallyError("the result names an instant-runoff winner without a count")
    if rounds is not None:
        last = rounds[-1]["counts"]
        standing = [c for c in range(n) if last[c] is not None]
        top = max(last[c] for c in standing)
        if irv_winner is None:
            if rounds[-1]["continuing"] != 0:
                raise TallyError("the instant-runoff count has a winner the result does not name")
        elif irv_winner not in standing or last[irv_winner] != top or top == 0:
            raise TallyError("the result's instant-runoff winner does not match its count")
    flags = (result.tie_broken, result.details.get("winner_tie_broken"))
    if not all(isinstance(flag, bool) for flag in flags):
        raise TallyError("the result's tie-break flags must be True or False")
    # The winner must be one the rule can have elected from these figures: the wording below relies on it.
    if (winner is None) == has_preferences(matrix):
        raise TallyError("a result has a winner exactly when some ballot expresses a preference")
    if result.rule in RANKING_ONLY_RULES:
        if rounds is None:
            raise TallyError(f"the {result.rule} rule needs the instant-runoff count")
        expected = irv_winner if result.rule == "irv" or champion is None else champion
        if winner != expected:
            raise TallyError("the result's winner is not the one its rule elects from these figures")
    elif result.rule in CONDORCET_RULES and champion is not None and winner != champion:
        raise TallyError("the result's winner is not the one its rule elects from these figures")
    agreement = winner_agreement(result)
    transfers = irv_transfers(result)
    round_ties = irv_ties(result)
    runoff: dict[str, Any] | None = None
    if rounds is not None and transfers is not None and round_ties is not None:
        runoff = {
            "rounds": list(rounds),
            "ties": [tie.to_obj() for tie in round_ties],
            "transfers": [transfer.to_obj() for transfer in transfers],
            "winner": irv_winner,
        }
    scores: list[int] | None = None
    if result.rule in SCORE_RULES:
        raw = result.details.get("scores")
        if not isinstance(raw, (list, tuple)) or len(raw) != n or any(not _is_int(value) for value in raw):
            raise TallyError("the result has no scores for its rule")
        scores = [int(value) for value in raw]
    smith = smith_set(matrix)
    return {
        "agreement": agreement.to_obj(),
        "ballots": int(result.ballots),
        "condorcet_loser": find_condorcet_loser(matrix),
        "condorcet_winner": champion,
        "irv": runoff,
        "irv_winner": irv_winner,
        "n_candidates": n,
        "pairwise": [list(row) for row in matrix],
        "ranking": [int(c) for c in ranking],
        "rule": result.rule,
        "scores": scores,
        "smith_set": list(smith),
        "source": "pairwise" if rounds is None else "rankings",
        "tie_broken": result.tie_broken,
        "winner": winner,
        "winner_in_smith_set": None if winner is None else winner in smith,
        "winner_tie_broken": flags[1],
    }


def explain(
    result: TallyResult,
    candidates: Sequence[str],
    *,
    comparison: RuleComparison | None = None,
    single_peaked: SinglePeakedReport | None = None,
    ties: TieReport | None = None,
) -> Explanation:
    """Explain ``result`` to a voter.

    ``candidates`` are the display names, one per candidate index
    (:func:`check_candidate_names`).  ``comparison``
    (:func:`medivote.tally.analysis.compare_rules`) adds the section on
    whether another rule would have elected someone else; ``single_peaked``
    (:func:`medivote.tally.analysis.single_peaked_report`) adds the median
    voter check; ``ties`` (:func:`medivote.tally.analysis.tie_report`) adds
    the tie-break order the seed gives and what it decided.  All three must
    have been computed from the same ballots and the same tie-break seed as
    ``result``.

    The explanation always states the rule the election used, the winner,
    whether a tie had to be broken, one paragraph on whether the head-to-head
    winner and the instant-runoff winner are the same candidate (section
    ``"agreement"``, see :func:`agreement_paragraph`), every head-to-head
    contest, the Condorcet winner and loser and the Smith set (each with a
    one-line definition), the closest contests, and the instant-runoff count
    round by round, with where each eliminated candidate's ballots went,
    whenever the result carries one.

    Raises :class:`TallyError` if ``result`` is not a well-formed
    :class:`TallyResult` (its Condorcet winner, ranking and instant-runoff
    winner are checked against its own matrix and rounds, and its winner
    against what its rule can elect from them: the instant-runoff winner for
    ``irv``, the head-to-head winner if there is one for the five rules that
    always elect that candidate, nobody exactly when no ballot expresses a
    preference; who wins a tie cannot be checked without the seed, nor the
    Borda winner without recounting), if the names are
    unusable, or if ``comparison`` or ``single_peaked`` does not belong to
    this result (different matrix, a different winner for the rule used, a
    different number of ballots or Condorcet winner).
    """
    facts = _checked_result(result)
    n: int = facts["n_candidates"]
    names = check_candidate_names(candidates, n)
    margins: MarginSummary = result_margins(result)
    facts["margins"] = margins.to_obj()
    facts["comparison"] = None
    facts["single_peaked"] = None
    facts["ties"] = None
    if comparison is not None:
        if not isinstance(comparison, RuleComparison) or comparison.n_candidates != n:
            raise TallyError("the comparison is not for this election")
        if [list(row) for row in comparison.pairwise] != facts["pairwise"]:
            raise TallyError("the comparison was made from other ballots than the result")
        used = comparison.winner_under(facts["rule"])
        if used is not None and used.winner != facts["winner"]:
            raise TallyError("the comparison was made with another tie-break seed than the result")
        if (
            comparison.condorcet_winner != facts["condorcet_winner"]
            or comparison.condorcet_loser != facts["condorcet_loser"]
            or list(comparison.smith_set) != facts["smith_set"]
        ):
            raise TallyError("the comparison does not match its own pairwise matrix")
        for entry in comparison.rules:
            fixed = facts["condorcet_winner"] if entry.rule in CONDORCET_RULES else None
            if entry.rule == "irv" or (entry.rule == "condorcet_irv" and fixed is None):
                fixed = facts["irv_winner"]
            elif fixed is None and has_preferences(comparison.pairwise):
                continue  # no head-to-head winner: who this rule elects cannot be checked without a recount
            if entry.winner != fixed:
                raise TallyError("the comparison names a winner its rule cannot elect from these figures")
        if (comparison.source == "rankings") != (facts["irv"] is not None):
            raise TallyError("the comparison and the result were not counted from the same kind of data")
        facts["comparison"] = comparison.to_obj()
    if single_peaked is not None:
        if not isinstance(single_peaked, SinglePeakedReport) or single_peaked.n_candidates != n:
            raise TallyError("the single-peaked report is not for this election")
        if facts["irv"] is not None and single_peaked.ballots != facts["ballots"]:
            raise TallyError("the single-peaked report was made from other ballots than the result")
        whole = single_peaked.complete_ballots == single_peaked.ballots
        if facts["irv"] is not None and whole and single_peaked.condorcet_winner != facts["condorcet_winner"]:
            raise TallyError("the single-peaked report was made from other ballots than the result")
        if facts["irv"] is not None and whole and single_peaked.peak_counts:
            # Every ballot is complete, so the first choices on the line are the first round of the runoff.
            first_round = facts["irv"]["rounds"][0]["counts"]
            if [first_round[c] for c in single_peaked.axis] != list(single_peaked.peak_counts):
                raise TallyError("the single-peaked report was made from other ballots than the result")
        facts["single_peaked"] = single_peaked.to_obj()
    if ties is not None:
        if not isinstance(ties, TieReport) or ties.n_candidates != n:
            raise TallyError("the tie report is not for this election")
        found = ties.to_obj()
        matrix = facts["pairwise"]
        if found["pairwise_ties"] != [[i, j] for i in range(n) for j in range(i + 1, n) if matrix[i][j] == matrix[j][i]]:
            raise TallyError("the tie report was made from other ballots than the result")
        if sorted(found["order"]) != list(range(n)):
            raise TallyError("the tie report's order must list every candidate once")
        if found["irv_ties"] != ([] if facts["irv"] is None else facts["irv"]["ties"]):
            raise TallyError("the tie report was made from other ballots or another seed than the result")
        place = {candidate: index for index, candidate in enumerate(found["order"])}
        for tie in found["irv_ties"]:
            if tie["tie_break"] == "seed" and tie["eliminated"] != max(tie["still_tied"], key=lambda c: place[c]):
                raise TallyError("the tie report's order is not the one the count followed")
        flags = [[entry.tie_broken, entry.winner_tie_broken] for entry in ties.rules if entry.rule == facts["rule"]]
        if flags != [[facts["tie_broken"], facts["winner_tie_broken"]]]:
            raise TallyError("the tie report was made from other ballots or another seed than the result")
        facts["ties"] = found
    agreement = _section("agreement", AGREEMENT_HEADING, [agreement_paragraph(facts, names)])
    sections = [_result_section(facts, names), agreement, _pairwise_section(facts, names, margins)]
    if facts["irv"] is not None:
        sections.append(_irv_section(facts, names, margins))
    if facts["scores"] is not None:
        sections.append(_section("scores", "Scores", [_SCORE_TEXT[facts["rule"]]], "scores"))
    if comparison is not None:
        sections.append(_rules_section(facts, names, comparison))
    if single_peaked is not None:
        sections.append(_median_section(facts, names, single_peaked))
    if ties is not None:
        sections.append(_ties_section(facts, names))
    return Explanation(names, facts, tuple(sections))


AGREEMENT_HEADING = "Do the head-to-head count and the instant runoff agree?"


def agreement_paragraph(facts: dict[str, Any], names: Sequence[str]) -> str:
    """One paragraph: are the head-to-head winner and the instant-runoff winner the same candidate?

    Written from ``facts["agreement"]`` (a
    :meth:`medivote.tally.analysis.WinnerAgreement.to_obj`), ``facts["rule"]``,
    ``facts["winner"]`` and, for the one sentence about a centre squeeze,
    ``facts.get("single_peaked")``.  Every sentence states something those
    facts say; tests/unit/test_review_tally.py and
    tests/unit/test_tally_report.py check each branch against an independent
    recount.

    The words "centre squeeze" are a claim about where the candidate stands,
    so they are asserted only when the facts prove it
    (:func:`centre_squeeze_line`).  Otherwise the paragraph defines the term
    and says that it was not shown here (the single-peaked report was
    supplied and does not prove it) or not checked (no report was supplied).
    """
    found: dict[str, Any] = facts["agreement"]
    status: str = found["status"]
    winner: int | None = facts["winner"]
    champion: int | None = found["condorcet_winner"]
    runoff: int | None = found["irv_winner"]
    elected = "nobody" if winner is None else names[winner]
    used = f"This election used the rule \"{RULE_LABELS[facts['rule']]}\", which elected {elected}."
    if status == AGREEMENT_NO_PREFERENCES:
        return (
            "There is nothing to compare: no ballot prefers any candidate to another, so there is no "
            f"head-to-head winner and no instant-runoff winner. {used}"
        )
    if status == AGREEMENT_NO_RUNOFF:
        who = (
            "No candidate wins every head-to-head contest."
            if champion is None
            else f"{names[champion]} wins every head-to-head contest."
        )
        return (
            "They cannot be compared here: only the head-to-head totals were supplied, and an instant runoff "
            f"needs the ballots themselves. {who} {used}"
        )
    if status == AGREEMENT_NO_CONDORCET_WINNER and runoff is not None:
        return (
            "There is no head-to-head winner to compare with: no candidate wins every head-to-head contest. "
            f"The instant runoff elects {names[runoff]}. {used}"
        )
    if status == AGREEMENT_SAME and champion is not None and champion == runoff:
        return (
            f"Yes, they are the same person. {names[champion]} wins every head-to-head contest and also wins "
            f"the instant runoff. {used}"
        )
    if status == AGREEMENT_DIFFERENT and champion is not None and runoff is not None and champion != runoff:
        x, y = names[champion], names[runoff]
        return (
            f"No, they are different people. {x} wins every head-to-head contest, but the instant runoff "
            f"eliminated {x} in round {found['squeezed_round']}, with "
            f"{_some(found['squeezed_votes'], 'vote', 'votes')}, "
            f"{'the fewest' if found['squeezed_tie_break'] == 'none' else 'tied for the fewest'} of the "
            f"{found['squeezed_standing']} candidates still in the race, and went on to elect {y}. Yet "
            f"{_some(found['preferred'], 'ballot prefers', 'ballots prefer')} {x} to {y} and only "
            f"{found['against']} the reverse. This means the counting rule decides this election: a rule that "
            f"elects the head-to-head winner whenever there is one elects {x}, and a plain instant runoff "
            f"elects {y}. An instant runoff looks only at the candidate each ballot currently counts for, so "
            f"it can eliminate a candidate who would beat each of the others one against one. "
            f"{_squeeze_sentence(facts, names, champion)} {used}"
        )
    raise TallyError("the explanation's comparison of the two winners is inconsistent")


SQUEEZE_DEFINITION = (
    "When the candidate passed over stands between the others on a line that fits every ballot, this is "
    "called a centre squeeze"
)


def centre_squeeze_line(facts: dict[str, Any]) -> list[int] | None:
    """The line that proves a centre squeeze, or ``None`` when the facts do not prove one.

    Proved means all of: the instant runoff passed over the head-to-head
    winner; a single-peaked report is among the facts and covers every
    ballot (none truncated); those ballots are single-peaked on its axis;
    and the head-to-head winner has at least one candidate on each side of
    it there.  Nothing weaker is called a centre squeeze.
    """
    found = facts.get("agreement")
    report = facts.get("single_peaked")
    if not isinstance(found, dict) or found.get("status") != AGREEMENT_DIFFERENT or not isinstance(report, dict):
        return None
    champion = found.get("condorcet_winner")
    axis = report.get("axis")
    if report.get("single_peaked") is not True or not isinstance(axis, list) or champion not in axis:
        return None
    if not report.get("ballots") or report.get("complete_ballots") != report.get("ballots"):
        return None
    if report.get("ballots") != facts.get("ballots") or not 0 < axis.index(champion) < len(axis) - 1:
        return None
    return list(axis)


def _squeeze_sentence(facts: dict[str, Any], names: Sequence[str], champion: int) -> str:
    line = centre_squeeze_line(facts)
    if line is not None:
        return (
            f"Here every ballot fits one line of the candidates, {' - '.join(names[c] for c in line)}, and "
            f"{names[champion]} stands between other candidates on it: this is what is called a centre squeeze."
        )
    if facts.get("single_peaked") is not None:
        return f"{SQUEEZE_DEFINITION}; the median voter check did not find that here."
    return f"{SQUEEZE_DEFINITION}; that was not checked for this explanation."


def _result_section(facts: dict[str, Any], names: Sequence[str]) -> dict[str, Any]:
    rule: str = facts["rule"]
    winner: int | None = facts["winner"]
    champion: int | None = facts["condorcet_winner"]
    paragraphs: list[str] = []
    if winner is None:
        paragraphs.append("There is no winner: no ballot prefers any candidate to another.")
    else:
        paragraphs.append(f"{names[winner]} is elected.")
    paragraphs.append(f"Counting rule used: {RULE_LABELS[rule]} (its name in the software is {rule}).")
    paragraphs.append(_RULE_SUMMARIES[rule])
    if facts["source"] == "rankings":
        counted = "1 ballot was counted." if facts["ballots"] == 1 else f"{facts['ballots']} ballots were counted."
        paragraphs.append(counted)
    else:
        paragraphs.append(
            "Only the head-to-head totals were supplied, not the ballots themselves; "
            f"they account for at least {_some(facts['ballots'], 'ballot', 'ballots')}."
        )
    if winner is not None:
        if rule == "condorcet_irv" and champion is not None:
            paragraphs.append(
                f"{names[winner]} wins every head-to-head contest (see the table below), and that decided the election."
            )
        elif rule == "condorcet_irv":
            paragraphs.append(
                "No candidate wins every head-to-head contest, so the instant runoff below decided the election."
            )
        elif rule == "irv":
            paragraphs.append("The instant runoff below decided the election.")
        elif rule in SCORE_RULES:
            paragraphs.append("The scores below decided the election.")
        else:
            paragraphs.append("The head-to-head contests below decided the election.")
        if facts["winner_tie_broken"]:
            paragraphs.append(
                f"An exact tie had to be broken, and that may have decided who won. Ties are broken by {_SEED}."
            )
        elif facts["tie_broken"]:
            # Not "further down the order": under condorcet_irv the tie can be one inside the instant
            # runoff that leaves the whole order of finish as it is.
            paragraphs.append(f"An exact tie was broken by {_SEED}. It did not affect who won.")
        else:
            # Not "no tie had to be broken": an instant-runoff tie settled by the votes of earlier rounds is a
            # tie that was broken, only not by the seed.
            paragraphs.append(f"Nothing under this rule was decided by {_SEED}.")
        paragraphs.append("Order of finish under this rule: " + ", ".join(names[c] for c in facts["ranking"]) + ".")
    return _section("result", "The result", paragraphs)


def _pairwise_section(facts: dict[str, Any], names: Sequence[str], margins: MarginSummary) -> dict[str, Any]:
    winner: int | None = facts["winner"]
    champion: int | None = facts["condorcet_winner"]
    loser: int | None = facts["condorcet_loser"]
    paragraphs = [
        "Every pair of candidates is compared separately: a ballot counts for whichever of the two it ranks "
        "higher, and a candidate left off a ballot counts as below every candidate on it."
    ]
    notes = [
        "Condorcet winner (the candidate who wins every head-to-head contest): "
        + ("there is none." if champion is None else names[champion] + "."),
        "Condorcet loser (the candidate who loses every head-to-head contest): "
        + ("there is none." if loser is None else names[loser] + "."),
        "Smith set (the smallest group of candidates who each beat every candidate outside the group): "
        + _join([names[c] for c in facts["smith_set"]])
        + ".",
    ]
    if winner is not None:
        if not facts["winner_in_smith_set"]:
            notes.append(f"Note: {names[winner]} was elected from outside the Smith set.")
        if winner == loser:
            notes.append(f"Warning: {names[winner]} was elected but loses every head-to-head contest.")
        if champion is not None and champion != winner:
            notes.append(f"Note: the rule used did not elect the Condorcet winner, {names[champion]}.")
    close = []
    for pair in margins.closest_contests:
        if pair.margin == 0:
            close.append(f"{names[pair.leader]} and {names[pair.trailer]} tie")
        else:
            close.append(f"{names[pair.leader]} beats {names[pair.trailer]} by {pair.margin}")
    if close:
        notes.append("Closest contests: " + "; ".join(close) + ".")
    return _section("pairwise", "Head to head", paragraphs, "pairwise", notes)


def _irv_section(facts: dict[str, Any], names: Sequence[str], margins: MarginSummary) -> dict[str, Any]:
    rule: str = facts["rule"]
    champion: int | None = facts["condorcet_winner"]
    irv_winner: int | None = facts["irv_winner"]
    paragraphs = [
        "In each round a ballot counts for the highest-ranked candidate on it who is still in the race. "
        "A candidate with more than half of the ballots still counting wins; otherwise the candidate with "
        "the fewest votes is eliminated and the ballots are counted again. A ballot with nobody left on it "
        "is exhausted and stops counting."
    ]
    if rule == "irv":
        paragraphs.append("This count decided the election.")
    elif rule == "condorcet_irv" and champion is None:
        paragraphs.append("This count decided the election, because no candidate wins every head-to-head contest.")
    elif rule == "condorcet_irv":
        paragraphs.append("This count is shown for comparison: the head-to-head result decided the election.")
    else:
        paragraphs.append(f"This count is shown for comparison: the election was decided by {RULE_LABELS[rule]}.")
    notes = [
        "The instant runoff has no winner: no ballot ranks anybody."
        if irv_winner is None
        else f"Instant-runoff winner: {names[irv_winner]}."
    ]
    for move in facts["irv"]["transfers"]:
        out = names[move["eliminated"]]
        if move["votes"] == 0:
            notes.append(f"After round {move['round']}, {out} was eliminated with no votes, so no ballot moved.")
            continue
        parts = [f"{gain} to {names[c]}" for c, gain in enumerate(move["to"]) if gain]
        if move["exhausted"]:
            parts.append(f"{move['exhausted']} to nobody (exhausted: nobody still in the race is ranked on them)")
        notes.append(
            f"After round {move['round']}, {out} was eliminated and {out}'s "
            f"{_some(move['votes'], 'ballot', 'ballots')} moved: " + "; ".join(parts) + "."
        )
    for tie in facts["irv"]["ties"]:
        tied = _join([names[c] for c in tie["tied"]])
        start = f"Round {tie['round']}: {tied} tied for the fewest votes ({tie['votes']} each)."
        out = names[tie["eliminated"]]
        if tie["tie_break"] == "earlier_rounds":
            notes.append(f"{start} The tie was settled by the votes in earlier rounds; {out} was eliminated.")
            continue
        left = ""
        if len(tie["still_tied"]) < len(tie["tied"]):
            left = f" The votes in earlier rounds left {_join([names[c] for c in tie['still_tied']])} tied."
        notes.append(
            f"{start}{left} The tie was settled by {_SEED}: the tied candidate who comes last in that order "
            f"goes out. {out} was eliminated."
        )
    closest = margins.closest_elimination
    if closest is not None:
        gap = "an exact tie" if closest.gap == 0 else f"a gap of {closest.gap}"
        notes.append(
            f"Closest elimination: in round {closest.round}, {names[closest.eliminated]} "
            f"({closest.eliminated_votes}) went out and {names[closest.survivor]} ({closest.survivor_votes}) "
            f"stayed in, {gap}."
        )
    if champion is not None and irv_winner is not None and champion != irv_winner:
        notes.append(
            f"The instant runoff does not elect {names[champion]}, who wins every head-to-head contest; "
            f"it elects {names[irv_winner]}."
        )
    return _section("irv", "Instant runoff, round by round", paragraphs, "irv", notes)


def _rules_section(facts: dict[str, Any], names: Sequence[str], comparison: RuleComparison) -> dict[str, Any]:
    rule: str = facts["rule"]
    winner: int | None = facts["winner"]
    elected = "nobody" if winner is None else names[winner]
    if comparison.rules_agree:
        paragraphs = [
            f"No. Every counting rule that could be applied elects {elected}, so the choice of rule made no "
            "difference to who won."
        ]
    else:
        paragraphs = [
            "Yes. The counting rules do not all elect the same candidate.",
            f"This election used {RULE_LABELS[rule]}, which elects {elected}.",
        ]
    notes: list[str] = []
    if comparison.unavailable:
        notes.append(
            "Not counted, because they need the ballots themselves and only the head-to-head totals were "
            "supplied: " + "; ".join(RULE_LABELS[name] for name in comparison.unavailable) + "."
        )
    seeded = [RULE_LABELS[entry.rule] for entry in comparison.rules if entry.winner_tie_broken]
    if seeded:
        notes.append(
            f"Under these rules an exact tie was broken by {_SEED} and may have decided the winner: "
            + "; ".join(seeded)
            + "."
        )
    default = comparison.default_winner
    if comparison.default_rule != rule and default is not None:
        place = "in" if comparison.default_in_smith_set else "outside"
        notes.append(
            f"The default rule ({RULE_LABELS[comparison.default_rule]}) elects {names[default]}, "
            f"who is {place} the Smith set."
        )
    return _section("rules", "Would another counting rule elect someone else?", paragraphs, "rules", notes)


def _median_section(facts: dict[str, Any], names: Sequence[str], report: SinglePeakedReport) -> dict[str, Any]:
    winner: int | None = facts["winner"]
    complete = report.complete_ballots
    paragraphs = [
        "Ballots are single-peaked when the candidates can be placed on one line so that every voter likes "
        "candidates less the further they are from that voter's favourite. The median voter theorem says that "
        "the first choice of the middle voter along that line then wins every head-to-head contest "
        "(an even number of voters has two middle voters, and this holds when they share a first choice)."
    ]
    if complete == 0:
        paragraphs.append(
            "There are no ballots, so there is nothing to check."
            if report.ballots == 0
            else "No ballot ranks every candidate, so there is nothing to check."
        )
        return _section("median", "The median voter check", paragraphs)
    if complete != report.ballots:
        paragraphs.append(
            f"{report.ballots - complete} of the {_some(report.ballots, 'ballot', 'ballots')} do not rank every "
            f"candidate and are left out of this check; it describes the other {complete} only."
        )
    line = " - ".join(names[c] for c in report.axis)
    if not report.single_peaked:
        paragraphs.append(
            "These ballots are not single-peaked: no line fits all of them, so the theorem says nothing about "
            "this election."
        )
        searched = (
            "Every possible line was tried."
            if report.search == SEARCH_EXHAUSTIVE
            else "It came from a limited search, so a better line may exist."
        )
        paragraphs.append(
            f"The best line found, {line}, fits {report.fitting_ballots} of the "
            f"{_some(complete, 'ballot', 'ballots')} ({_percent(report.fitting_ballots, complete)}). {searched}"
        )
        return _section("median", "The median voter check", paragraphs)
    paragraphs.append(f"These ballots are single-peaked on the line {line}.")
    notes: list[str] = []
    middle = report.median_peak
    if middle is not None and complete % 2 == 1:
        notes.append(f"The middle voter along the line has {names[middle]} as first choice.")
    elif middle is not None:
        notes.append(
            f"With an even number of voters there are two middle voters; both have {names[middle]} as first choice."
        )
    else:
        notes.append(
            "With an even number of voters there are two middle voters, and their first choices differ: "
            + _join([names[c] for c in report.median_peaks])
            + ". These two candidates tie each other, so the theorem promises no head-to-head winner."
        )
    if report.matches_theorem and report.prediction == PREDICTION_WINNER and middle is not None:
        notes.append(f"As the theorem says, {names[middle]} wins every head-to-head contest among these ballots.")
    elif report.matches_theorem:
        notes.append("As expected, no candidate wins every head-to-head contest among these ballots.")
    else:
        found = report.condorcet_winner
        notes.append(
            "WARNING: the count does not agree with the theorem: it finds "
            + ("no head-to-head winner" if found is None else names[found] + " as head-to-head winner")
            + ". That should be impossible and points to a fault in the software; please report it."
        )
    if middle is not None and winner is not None:
        if winner == middle:
            notes.append("The rule used elected the middle voter's first choice.")
        else:
            notes.append(f"The rule used elected {names[winner]}, not the middle voter's first choice.")
    return _section("median", "The median voter check", paragraphs, "peaks", notes)


def _ties_section(facts: dict[str, Any], names: Sequence[str]) -> dict[str, Any]:
    found: dict[str, Any] = facts["ties"]
    order: list[int] = found["order"]
    place = {candidate: index for index, candidate in enumerate(order)}
    paragraphs = [
        f"Whenever candidates are exactly tied, the tie is broken by {_SEED}. "
        "The candidate earlier in that order gets the better outcome.",
        "For this election the order is: " + ", ".join(names[c] for c in order) + ".",
    ]
    notes: list[str] = []
    pairs = [f"{names[i]} and {names[j]}" for i, j in found["pairwise_ties"]]
    notes.append(
        "Head-to-head ties: " + "; ".join(pairs) + "." if pairs else "No pair of candidates ties head to head."
    )
    for tie in found["irv_ties"]:
        if tie["tie_break"] != "seed":
            continue
        among = sorted(tie["still_tied"], key=lambda c: place[c])
        notes.append(
            f"Instant runoff, round {tie['round']}: the order among the tied candidates is "
            + ", ".join(names[c] for c in among)
            + f"; {names[tie['eliminated']]} comes last and was eliminated."
        )
    decided = [RULE_LABELS[entry["rule"]] for entry in found["rules"] if entry["tie_broken"]]
    maybe = [RULE_LABELS[entry["rule"]] for entry in found["rules"] if entry["winner_tie_broken"]]
    if decided:
        notes.append("The order decided something in the outcome under: " + "; ".join(decided) + ".")
    else:
        notes.append("No counting rule that could be applied needed the order.")
    if maybe:
        notes.append("It may have decided who won under: " + "; ".join(maybe) + ".")
    elif decided:
        notes.append("It did not decide who won under any of them.")
    return _section("ties", "Ties and the tie-break order", paragraphs, None, notes)
