"""What a count means: does the rule matter, is there a median voter, how close was it.

Analysis, not a tally rule: nothing here decides an election.  Pure
functions, integers only, no clock, no ``random``, no floats; the same input
gives the same ``to_obj()`` on every machine.

* :func:`compare_rules` - the winner under every counting rule the data
  supports, grouped by winner, with the Condorcet winner, the Condorcet loser
  and the Smith set.
* :func:`single_peaked_report` - whether the complete rankings are
  single-peaked on some line of the candidates, and if so whether the median
  voter's first choice is the Condorcet winner, as the median voter theorem
  says it must be.
* :func:`margin_summary` / :func:`result_margins` - the closest head-to-head
  contests and the closest instant-runoff elimination.

Words used below.  ``i`` *beats* ``j`` when strictly more ballots prefer
``i`` to ``j`` than the reverse.  The *Condorcet winner* beats every other
candidate; the *Condorcet loser* is beaten by every other candidate.  The
*Smith set* is the smallest non-empty set of candidates each of whom beats
every candidate outside it.

The median voter, and the convention for an even number of voters
-------------------------------------------------------------------
Sort the voters by where their first choice lies on the axis.  With ``v``
voters numbered from 1, the *lower* median voter is number ``(v + 1) // 2``
and the *upper* median voter is number ``v // 2 + 1``.  They are the same
voter when ``v`` is odd.  ``median_peaks`` lists their first choices (one
entry when they coincide, two otherwise, none without voters) and
``median_peak`` is the shared first choice, or ``None`` when the two middle
voters differ.  What the theorem then says about single-peaked ballots:

* the two middle voters share a first choice (always, when ``v`` is odd):
  that candidate is the Condorcet winner (``prediction ==
  "condorcet_winner"``);
* they differ (possible only when ``v`` is even): those two candidates tie
  each other exactly and there is no Condorcet winner (``prediction ==
  "no_condorcet_winner"``).

``matches_theorem`` says whether the package's own pairwise count agrees.  It
is never forced to ``True``: a profile on which it came out ``False`` would
be a fault in this package, and the report says so instead of hiding it.

The bound on the search for a best axis
---------------------------------------
When the complete rankings are not single-peaked, the report gives an axis
that as many ballots as possible fit.  Every axis is tried (mirror images
once) when ``n! / 2`` axes times the number of distinct rankings is at most
:data:`EXHAUSTIVE_WORK`; that always covers up to five candidates.  Beyond
that a greedy search is used: take the distinct rankings from most to least
frequent (at most :data:`GREEDY_MAX_RANKINGS` of them) and keep each one that
still fits a common axis with those already kept.  ``search`` says which was
used; after a greedy search the share reported is a lower bound on the best
possible share, not the best itself.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from itertools import permutations
from typing import Any, Sequence

from ..errors import TallyError
from .ballots import Ranking, check_candidate_count, group_rankings, normalise_rankings
from .condorcet import condorcet_winner, smith_set
from .median import find_single_peaked_axis, median_peak
from .pairwise import Matrix, pairwise_counts, validate_pairwise
from .rules import DEFAULT_RULE, RANKING_ONLY_RULES, RULES, TallyResult, tally
from .ties import check_tie_seed, positions

EXHAUSTIVE_WORK = 60_000
GREEDY_MAX_RANKINGS = 64
MAX_MARGIN_LIMIT = 64

SOURCE_RANKINGS = "rankings"
SOURCE_PAIRWISE = "pairwise"
SEARCH_EXACT = "exact"  # single-peaked: the axis was constructed, nothing to search
SEARCH_EXHAUSTIVE = "exhaustive"
SEARCH_GREEDY = "greedy"
PREDICTION_NONE = "none"
PREDICTION_WINNER = "condorcet_winner"
PREDICTION_NO_WINNER = "no_condorcet_winner"
_TIE_BREAKS = ("none", "earlier_rounds", "seed")


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _candidate(value: Any, n: int, what: str) -> int:
    if not _is_int(value) or not 0 <= value < n:
        raise TallyError(f"{what} is not a candidate index")
    return int(value)


def _optional_candidate(value: Any, n: int, what: str) -> int | None:
    return None if value is None else _candidate(value, n, what)


def _count(value: Any, what: str) -> int:
    if not _is_int(value) or value < 0:
        raise TallyError(f"{what} must be a non-negative integer")
    return int(value)


def _flag(value: Any, what: str) -> bool:
    if not isinstance(value, bool):
        raise TallyError(f"{what} must be True or False")
    return value


def _candidates(value: Any, n: int, what: str) -> tuple[int, ...]:
    if not isinstance(value, (list, tuple)):
        raise TallyError(f"{what} must be a list of candidate indices")
    out = tuple(_candidate(item, n, what) for item in value)
    if len(set(out)) != len(out):
        raise TallyError(f"{what} names a candidate twice")
    return out


# -- comparing the rules -----------------------------------------------------


def condorcet_loser(matrix: Sequence[Sequence[int]]) -> int | None:
    """The candidate every other candidate strictly beats, or ``None``.

    A pairwise tie is not a defeat, so a candidate who ties somebody is not a
    Condorcet loser.
    """
    if not isinstance(matrix, (list, tuple)):
        raise TallyError("a pairwise matrix must be a list or tuple of rows")
    m = validate_pairwise(matrix, len(matrix))
    return find_condorcet_loser(m)


def find_condorcet_loser(m: Matrix) -> int | None:
    n = len(m)
    for i in range(n):
        if all(m[j][i] > m[i][j] for j in range(n) if j != i):
            return i
    return None


@dataclass(frozen=True)
class RuleWinner:
    """Who one rule elects.  ``winner_tie_broken``: the seed may have decided that."""

    rule: str
    winner: int | None
    winner_tie_broken: bool

    def to_obj(self) -> dict[str, Any]:
        return {"rule": self.rule, "winner": self.winner, "winner_tie_broken": self.winner_tie_broken}


@dataclass(frozen=True)
class WinnerGroup:
    """The rules that elect the same candidate (``None``: no winner)."""

    winner: int | None
    rules: tuple[str, ...]

    def to_obj(self) -> dict[str, Any]:
        return {"rules": list(self.rules), "winner": self.winner}


@dataclass(frozen=True)
class RuleComparison:
    """The outcome of :func:`compare_rules`.

    * ``source`` - ``"rankings"`` or ``"pairwise"``: what was supplied.
    * ``pairwise`` - the matrix every figure here was computed from.
    * ``rules`` - one :class:`RuleWinner` per rule that could be counted, in
      the order of ``RULES``.  ``unavailable`` lists the others (the rules
      that need the ballots themselves, when only a matrix was supplied).
    * ``groups`` - the same rules grouped by winner, in order of first
      appearance; ``rules_agree`` is True when there is exactly one group.
    * ``condorcet_winner``, ``condorcet_loser``, ``smith_set`` - see the
      module docstring.
    * ``default_winner`` - the winner under ``default_rule``
      (``medivote.tally.DEFAULT_RULE``), ``None`` when that rule is
      unavailable or elects nobody; ``default_in_smith_set`` is ``None`` in
      the same cases.
    """

    n_candidates: int
    source: str
    pairwise: tuple[tuple[int, ...], ...]
    rules: tuple[RuleWinner, ...]
    unavailable: tuple[str, ...]
    groups: tuple[WinnerGroup, ...]
    rules_agree: bool
    condorcet_winner: int | None
    condorcet_loser: int | None
    smith_set: tuple[int, ...]
    default_rule: str
    default_winner: int | None
    default_in_smith_set: bool | None

    def __post_init__(self) -> None:
        n = check_candidate_count(self.n_candidates)
        if self.source not in (SOURCE_RANKINGS, SOURCE_PAIRWISE):
            raise TallyError("a comparison's source must be rankings or pairwise")
        if validate_pairwise(self.pairwise, n) != self.pairwise:
            raise TallyError("a comparison's matrix must be a tuple of tuples")
        seen: list[str] = []
        for entry in self.rules:
            if not isinstance(entry, RuleWinner) or entry.rule not in RULES or entry.rule in seen:
                raise TallyError("a comparison lists an unknown or repeated rule")
            _optional_candidate(entry.winner, n, "a rule's winner")
            _flag(entry.winner_tie_broken, "winner_tie_broken")
            seen.append(entry.rule)
        if not isinstance(self.unavailable, tuple) or any(
            not isinstance(rule, str) or rule not in RULES or rule in seen for rule in self.unavailable
        ):
            raise TallyError("a comparison lists an unknown or repeated rule")
        if not isinstance(self.rules, tuple) or not self.rules or len(seen) + len(set(self.unavailable)) != len(RULES):
            raise TallyError("a comparison must account for every rule exactly once")
        if not isinstance(self.groups, tuple) or self.groups != _group(self.rules):
            raise TallyError("a comparison's groups do not match its rules")
        if _flag(self.rules_agree, "rules_agree") != (len(self.groups) == 1):
            raise TallyError("rules_agree does not match the groups")
        _optional_candidate(self.condorcet_winner, n, "the Condorcet winner")
        _optional_candidate(self.condorcet_loser, n, "the Condorcet loser")
        if not isinstance(self.smith_set, tuple) or not _candidates(self.smith_set, n, "the Smith set"):
            raise TallyError("the Smith set must be a non-empty tuple of candidates")
        if self.default_rule not in RULES:
            raise TallyError("unknown default rule")
        _optional_candidate(self.default_winner, n, "the default rule's winner")
        if self.default_in_smith_set is not None:
            _flag(self.default_in_smith_set, "default_in_smith_set")

    def winner_under(self, rule: str) -> RuleWinner | None:
        """The entry for ``rule``, or ``None`` if it could not be counted."""
        for entry in self.rules:
            if entry.rule == rule:
                return entry
        return None

    def to_obj(self) -> dict[str, Any]:
        return {
            "condorcet_loser": self.condorcet_loser,
            "condorcet_winner": self.condorcet_winner,
            "default_in_smith_set": self.default_in_smith_set,
            "default_rule": self.default_rule,
            "default_winner": self.default_winner,
            "groups": [group.to_obj() for group in self.groups],
            "n_candidates": self.n_candidates,
            "pairwise": [list(row) for row in self.pairwise],
            "rules": [entry.to_obj() for entry in self.rules],
            "rules_agree": self.rules_agree,
            "smith_set": list(self.smith_set),
            "source": self.source,
            "unavailable": list(self.unavailable),
        }


def _group(rules: Sequence[RuleWinner]) -> tuple[WinnerGroup, ...]:
    order: list[int | None] = []
    members: dict[int | None, list[str]] = {}
    for entry in rules:
        if entry.winner not in members:
            order.append(entry.winner)
            members[entry.winner] = []
        members[entry.winner].append(entry.rule)
    return tuple(WinnerGroup(winner, tuple(members[winner])) for winner in order)


def compare_rules(
    n: int,
    *,
    rankings: Sequence[Sequence[int]] | None = None,
    pairwise: Sequence[Sequence[int]] | None = None,
    tie_seed: bytes,
    allow_unseeded: bool = False,
) -> RuleComparison:
    """The winner under every rule the data supports, and whether they agree.

    Exactly one of ``rankings`` and ``pairwise`` must be given, as for
    :func:`medivote.tally.tally`, and the same ``tie_seed`` the election uses
    (an empty seed is refused unless ``allow_unseeded=True``).  With rankings
    all seven rules are counted; with only a matrix the two rules that need
    the ballots (``condorcet_irv`` and ``irv``) are listed as unavailable and
    ``default_winner`` is ``None``.

    Every winner here is the one :func:`medivote.tally.tally` returns for the
    same input; this function counts nothing itself.

    Raises :class:`TallyError` for anything :func:`tally` would refuse.
    """
    count = check_candidate_count(n)
    check_tie_seed(tie_seed, allow_unseeded)
    if (rankings is None) == (pairwise is None):
        raise TallyError("give exactly one of rankings and pairwise")
    base: TallyResult | None = None
    if rankings is not None:
        base = tally(DEFAULT_RULE, count, rankings=rankings, tie_seed=tie_seed, allow_unseeded=allow_unseeded)
        matrix: Matrix = base.pairwise
    else:
        matrix = validate_pairwise(pairwise, count)
    winners: list[RuleWinner] = []
    unavailable: list[str] = []
    for rule in RULES:
        if rule not in RANKING_ONLY_RULES:
            result = tally(rule, count, pairwise=matrix, tie_seed=tie_seed, allow_unseeded=allow_unseeded)
        elif base is None:
            unavailable.append(rule)
            continue
        elif rule == base.rule:
            result = base
        elif rule == "irv":
            # The instant-runoff count every result carries is the ``irv`` rule itself.
            winners.append(RuleWinner(rule, base.irv_winner, bool(base.details["irv"]["winner_tie_broken"])))
            continue
        else:
            result = tally(rule, count, rankings=rankings, tie_seed=tie_seed, allow_unseeded=allow_unseeded)
        winners.append(RuleWinner(rule, result.winner, bool(result.details["winner_tie_broken"])))
    smith = smith_set(matrix)
    default = next((entry.winner for entry in winners if entry.rule == DEFAULT_RULE), None)
    groups = _group(winners)
    return RuleComparison(
        n_candidates=count,
        source=SOURCE_RANKINGS if base is not None else SOURCE_PAIRWISE,
        pairwise=matrix,
        rules=tuple(winners),
        unavailable=tuple(unavailable),
        groups=groups,
        rules_agree=len(groups) == 1,
        condorcet_winner=condorcet_winner(matrix),
        condorcet_loser=find_condorcet_loser(matrix),
        smith_set=smith,
        default_rule=DEFAULT_RULE,
        default_winner=default,
        default_in_smith_set=None if default is None else default in smith,
    )


# -- single-peaked ballots and the median voter -------------------------------


@dataclass(frozen=True)
class SinglePeakedReport:
    """The outcome of :func:`single_peaked_report`.

    * ``ballots`` - how many rankings were supplied; ``complete_ballots`` -
      how many of them rank every candidate.  Only those are analysed:
      every field below is about the complete ballots alone.
    * ``single_peaked`` - they are all single-peaked on ``axis`` (true of
      every axis when there are none).
    * ``axis`` - a left-to-right line of all candidates: the one the ballots
      are single-peaked on, otherwise the best one found.
    * ``fitting_ballots`` - how many complete ballots are single-peaked on
      ``axis`` (all of them when ``single_peaked``).
    * ``search`` - ``"exact"`` when single-peaked, else ``"exhaustive"``
      (every axis was tried: ``fitting_ballots`` is the largest possible) or
      ``"greedy"`` (a lower bound); ``axes_tried`` is how many axes were
      scored.
    * ``peak_counts`` - when single-peaked, the number of first choices for
      the candidate at each place on ``axis``; empty otherwise.
    * ``median_peaks``, ``median_peak``, ``prediction``, ``matches_theorem`` -
      see the module docstring; set only when single-peaked with at least one
      ballot (``()``, ``None``, ``"none"``, ``None`` otherwise).
    * ``condorcet_winner`` - of the complete ballots.
    """

    n_candidates: int
    ballots: int
    complete_ballots: int
    single_peaked: bool
    axis: tuple[int, ...]
    fitting_ballots: int
    search: str
    axes_tried: int
    peak_counts: tuple[int, ...]
    median_peaks: tuple[int, ...]
    median_peak: int | None
    condorcet_winner: int | None
    prediction: str
    matches_theorem: bool | None

    def __post_init__(self) -> None:
        n = check_candidate_count(self.n_candidates)
        if _count(self.complete_ballots, "complete_ballots") > _count(self.ballots, "ballots"):
            raise TallyError("more complete ballots than ballots")
        _flag(self.single_peaked, "single_peaked")
        if not isinstance(self.axis, tuple) or len(_candidates(self.axis, n, "the axis")) != n:
            raise TallyError("an axis must list every candidate exactly once")
        if _count(self.fitting_ballots, "fitting_ballots") > self.complete_ballots:
            raise TallyError("more fitting ballots than complete ballots")
        if self.search not in (SEARCH_EXACT, SEARCH_EXHAUSTIVE, SEARCH_GREEDY):
            raise TallyError("unknown search kind")
        _count(self.axes_tried, "axes_tried")
        if not isinstance(self.peak_counts, tuple) or len(self.peak_counts) not in (0, n):
            raise TallyError("peak_counts must be empty or have one entry per candidate")
        if sum(_count(value, "a peak count") for value in self.peak_counts) not in (0, self.complete_ballots):
            raise TallyError("peak_counts do not add up to the complete ballots")
        if not isinstance(self.median_peaks, tuple) or len(_candidates(self.median_peaks, n, "median_peaks")) > 2:
            raise TallyError("median_peaks holds at most two candidates")
        _optional_candidate(self.median_peak, n, "the median peak")
        _optional_candidate(self.condorcet_winner, n, "the Condorcet winner")
        if self.prediction not in (PREDICTION_NONE, PREDICTION_WINNER, PREDICTION_NO_WINNER):
            raise TallyError("unknown prediction")
        if self.matches_theorem is not None:
            _flag(self.matches_theorem, "matches_theorem")

    def to_obj(self) -> dict[str, Any]:
        return {
            "axes_tried": self.axes_tried,
            "axis": list(self.axis),
            "ballots": self.ballots,
            "complete_ballots": self.complete_ballots,
            "condorcet_winner": self.condorcet_winner,
            "fitting_ballots": self.fitting_ballots,
            "matches_theorem": self.matches_theorem,
            "median_peak": self.median_peak,
            "median_peaks": list(self.median_peaks),
            "n_candidates": self.n_candidates,
            "peak_counts": list(self.peak_counts),
            "prediction": self.prediction,
            "search": self.search,
            "single_peaked": self.single_peaked,
        }


def _fits(ranking: Ranking, pos: Sequence[int]) -> bool:
    """True if the complete ``ranking`` is single-peaked on the axis with these positions."""
    low = high = pos[ranking[0]]
    for candidate in ranking[1:]:
        place = pos[candidate]
        if place == low - 1:
            low = place
        elif place == high + 1:
            high = place
        else:
            return False
    return True


def _fit_count(grouped: Sequence[tuple[Ranking, int]], axis: Sequence[int]) -> int:
    pos = positions(axis)
    return sum(weight for ranking, weight in grouped if _fits(ranking, pos))


def _best_axis(grouped: Sequence[tuple[Ranking, int]], n: int) -> tuple[tuple[int, ...], int, str, int]:
    """``(axis, fitting ballots, search kind, axes scored)`` for a profile that is not single-peaked."""
    by_frequency = sorted(grouped, key=lambda item: (-item[1], item[0]))[:GREEDY_MAX_RANKINGS]
    kept: list[Ranking] = []
    best: tuple[int, ...] = tuple(range(n))
    for ranking, _ in by_frequency:
        trial = find_single_peaked_axis([*kept, ranking], n)
        if trial is not None:
            kept.append(ranking)
            best = trial
    best_fit = _fit_count(grouped, best)
    if math.factorial(n) // 2 * len(grouped) > EXHAUSTIVE_WORK:
        return best, best_fit, SEARCH_GREEDY, 1
    tried = 0
    best_fit = -1
    for axis in permutations(range(n)):
        if axis[0] > axis[-1]:
            continue  # the mirror image of an axis already tried
        tried += 1
        fit = _fit_count(grouped, axis)
        if fit > best_fit:
            best, best_fit = axis, fit
    return best, best_fit, SEARCH_EXHAUSTIVE, tried


def single_peaked_report(n: int, rankings: Sequence[Sequence[int]]) -> SinglePeakedReport:
    """Are the complete rankings single-peaked, and does the median voter theorem hold on them?

    Rankings that leave a candidate out are counted in ``ballots`` and then
    set aside: single-peakedness is defined for complete rankings only
    (:mod:`medivote.tally.median`).  See the module docstring for the median
    convention with an even number of voters and for the bound on the search
    when the rankings are not single-peaked.

    Raises :class:`TallyError` for an illegal ``n`` or an invalid ranking.
    """
    count = check_candidate_count(n)
    supplied = normalise_rankings(rankings, count)
    complete = [ranking for ranking in supplied if len(ranking) == count]
    grouped = group_rankings(complete)
    matrix: Matrix = tuple(tuple(row) for row in pairwise_counts(grouped, count))
    champion = condorcet_winner(matrix)
    axis = find_single_peaked_axis(complete, count)
    if axis is None:
        best, fit, search, tried = _best_axis(grouped, count)
        return SinglePeakedReport(
            n_candidates=count,
            ballots=len(supplied),
            complete_ballots=len(complete),
            single_peaked=False,
            axis=best,
            fitting_ballots=fit,
            search=search,
            axes_tried=tried,
            peak_counts=(),
            median_peaks=(),
            median_peak=None,
            condorcet_winner=champion,
            prediction=PREDICTION_NONE,
            matches_theorem=None,
        )
    pos = positions(axis)
    peak_counts = [0] * count
    for ranking, weight in grouped:
        peak_counts[pos[ranking[0]]] += weight
    voters = len(complete)
    peaks: tuple[int, ...] = ()
    middle: int | None = None
    prediction = PREDICTION_NONE
    matches: bool | None = None
    if voters:
        lower = _peak_of_voter((voters + 1) // 2, peak_counts, axis)
        upper = _peak_of_voter(voters // 2 + 1, peak_counts, axis)
        peaks = (lower,) if lower == upper else (lower, upper)
        middle = median_peak(complete, axis)
        if middle is not None:
            prediction, matches = PREDICTION_WINNER, champion == middle
        else:
            prediction, matches = PREDICTION_NO_WINNER, champion is None
    return SinglePeakedReport(
        n_candidates=count,
        ballots=len(supplied),
        complete_ballots=voters,
        single_peaked=True,
        axis=axis,
        fitting_ballots=voters,
        search=SEARCH_EXACT,
        axes_tried=1,
        peak_counts=tuple(peak_counts),
        median_peaks=peaks,
        median_peak=middle,
        condorcet_winner=champion,
        prediction=prediction,
        matches_theorem=matches,
    )


def _peak_of_voter(number: int, peak_counts: Sequence[int], axis: Sequence[int]) -> int:
    """First choice of voter ``number`` (from 1) when voters are sorted along the axis."""
    seen = 0
    for place, votes in enumerate(peak_counts):
        seen += votes
        if number <= seen:
            return axis[place]
    raise TallyError("internal error: no such voter")


# -- how close it was --------------------------------------------------------


@dataclass(frozen=True)
class PairMargin:
    """One head-to-head contest.  On a tie ``leader`` is the lower index."""

    leader: int
    trailer: int
    leader_votes: int
    trailer_votes: int

    @property
    def margin(self) -> int:
        return self.leader_votes - self.trailer_votes

    def to_obj(self) -> dict[str, Any]:
        return {
            "leader": self.leader,
            "leader_votes": self.leader_votes,
            "margin": self.margin,
            "trailer": self.trailer,
            "trailer_votes": self.trailer_votes,
        }


@dataclass(frozen=True)
class EliminationMargin:
    """One instant-runoff elimination: ``eliminated`` went out, ``survivor`` had the next fewest votes."""

    round: int
    eliminated: int
    eliminated_votes: int
    survivor: int
    survivor_votes: int
    tie_break: str

    @property
    def gap(self) -> int:
        return self.survivor_votes - self.eliminated_votes

    def to_obj(self) -> dict[str, Any]:
        return {
            "eliminated": self.eliminated,
            "eliminated_votes": self.eliminated_votes,
            "gap": self.gap,
            "round": self.round,
            "survivor": self.survivor,
            "survivor_votes": self.survivor_votes,
            "tie_break": self.tie_break,
        }


@dataclass(frozen=True)
class MarginSummary:
    """The closest contests (smallest margin first) and the closest elimination, if any."""

    closest_contests: tuple[PairMargin, ...]
    closest_elimination: EliminationMargin | None

    def to_obj(self) -> dict[str, Any]:
        return {
            "closest_contests": [pair.to_obj() for pair in self.closest_contests],
            "closest_elimination": None if self.closest_elimination is None else self.closest_elimination.to_obj(),
        }


def irv_rounds(result: TallyResult) -> tuple[dict[str, Any], ...] | None:
    """The instant-runoff rounds a result carries, strictly checked, or ``None`` if it has none.

    Each round is a fresh dict with exactly the keys of
    :meth:`medivote.tally.IRVRound.to_obj`.  Raises :class:`TallyError` if
    ``details["irv"]`` is present but is not a well-formed count for
    ``result.n_candidates`` candidates.
    """
    if not isinstance(result, TallyResult) or not isinstance(result.details, dict):
        raise TallyError("not a tally result")
    n = check_candidate_count(result.n_candidates)
    record = result.details.get("irv")
    if record is None:
        return None
    if not isinstance(record, dict) or not isinstance(record.get("rounds"), (list, tuple)):
        raise TallyError("malformed instant-runoff record")
    if not 1 <= len(record["rounds"]) <= n:
        raise TallyError("an instant-runoff count has between one round and one per candidate")
    keys = {"continuing", "counts", "eliminated", "exhausted", "round", "threshold", "tie_break"}
    out: list[dict[str, Any]] = []
    gone: set[int] = set()
    for number, entry in enumerate(record["rounds"], start=1):
        if not isinstance(entry, dict) or set(entry) != keys:
            raise TallyError("malformed instant-runoff round")
        counts = entry["counts"]
        if not isinstance(counts, (list, tuple)) or len(counts) != n or entry["round"] != number:
            raise TallyError("malformed instant-runoff round")
        if isinstance(entry["round"], bool) or entry["tie_break"] not in _TIE_BREAKS:
            raise TallyError("malformed instant-runoff round")
        standing = [c for c in range(n) if counts[c] is not None]
        if set(range(n)) - set(standing) != gone:
            raise TallyError("an instant-runoff round does not follow from the one before")
        votes = sum(_count(counts[c], "a round count") for c in standing)
        if votes != _count(entry["continuing"], "continuing"):
            raise TallyError("an instant-runoff round does not add up")
        eliminated = _optional_candidate(entry["eliminated"], n, "the eliminated candidate")
        last = number == len(record["rounds"])
        if (eliminated is None) != last or (eliminated is not None and eliminated not in standing):
            raise TallyError("an instant-runoff round eliminates the wrong candidate")
        if eliminated is not None:
            gone.add(eliminated)
        out.append(
            {
                "continuing": votes,
                "counts": [None if value is None else int(value) for value in counts],
                "eliminated": eliminated,
                "exhausted": _count(entry["exhausted"], "exhausted"),
                "round": number,
                "threshold": _count(entry["threshold"], "threshold"),
                "tie_break": str(entry["tie_break"]),
            }
        )
    return tuple(out)


def _check_limit(limit: Any) -> int:
    if not _is_int(limit) or not 0 <= limit <= MAX_MARGIN_LIMIT:
        raise TallyError(f"limit must be an integer between 0 and {MAX_MARGIN_LIMIT}")
    return int(limit)


def _closest_contests(m: Matrix, limit: int) -> tuple[PairMargin, ...]:
    n = len(m)
    pairs: list[PairMargin] = []
    for i in range(n):
        for j in range(i + 1, n):
            if m[j][i] > m[i][j]:
                pairs.append(PairMargin(j, i, m[j][i], m[i][j]))
            else:
                pairs.append(PairMargin(i, j, m[i][j], m[j][i]))
    pairs.sort(key=lambda pair: (pair.margin, min(pair.leader, pair.trailer), max(pair.leader, pair.trailer)))
    return tuple(pairs[:limit])


def _closest_elimination(rounds: Sequence[dict[str, Any]]) -> EliminationMargin | None:
    best: EliminationMargin | None = None
    for entry in rounds:
        out = entry["eliminated"]
        if out is None:
            continue
        counts = entry["counts"]
        others = [c for c in range(len(counts)) if counts[c] is not None and c != out]
        if not others:
            continue
        survivor = min(others, key=lambda c: (counts[c], c))
        if counts[survivor] == 0:
            continue  # a tie between candidates nobody votes for cannot change anything
        found = EliminationMargin(entry["round"], out, counts[out], survivor, counts[survivor], entry["tie_break"])
        if found.gap < 0:
            raise TallyError("an instant-runoff round eliminates a candidate who did not have the fewest votes")
        if best is None or found.gap <= best.gap:
            best = found  # among equal gaps the later round, the one nearer the decision
    return best


def result_margins(result: TallyResult, *, limit: int = 3) -> MarginSummary:
    """How close a counted result was.

    ``closest_contests`` are the ``limit`` head-to-head contests with the
    smallest margin (ties, margin 0, first; then by candidate index).
    ``closest_elimination`` is the instant-runoff round in which the
    eliminated candidate was nearest to the candidate with the next fewest
    votes (the later round if two are equally near); eliminations in which
    that next candidate has no votes either are left out, because they
    cannot change the count.  It is ``None`` when the result carries no
    instant-runoff count or nobody was eliminated that way.

    Raises :class:`TallyError` if ``result`` is not a well-formed result.
    """
    size = _check_limit(limit)
    rounds = irv_rounds(result)
    matrix = validate_pairwise(result.pairwise, check_candidate_count(result.n_candidates))
    return MarginSummary(_closest_contests(matrix, size), None if rounds is None else _closest_elimination(rounds))


def margin_summary(
    n: int,
    *,
    rankings: Sequence[Sequence[int]] | None = None,
    pairwise: Sequence[Sequence[int]] | None = None,
    tie_seed: bytes,
    limit: int = 3,
    allow_unseeded: bool = False,
) -> MarginSummary:
    """:func:`result_margins` straight from ballots or a matrix.

    With only a matrix there is no instant-runoff count, so
    ``closest_elimination`` is ``None``.  The seed matters only for which
    candidate an exactly tied elimination removed.
    """
    count = check_candidate_count(n)
    size = _check_limit(limit)
    if (rankings is None) == (pairwise is None):
        raise TallyError("give exactly one of rankings and pairwise")
    rule = DEFAULT_RULE if rankings is not None else "ranked_pairs"
    result = tally(
        rule, count, rankings=rankings, pairwise=pairwise, tie_seed=tie_seed, allow_unseeded=allow_unseeded
    )
    return result_margins(result, limit=size)
