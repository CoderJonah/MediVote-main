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
* :func:`winner_agreement` - is the head-to-head (Condorcet) winner also the
  instant-runoff winner, and if not, in which round the instant runoff
  eliminated the Condorcet winner (the "centre squeeze").
* :func:`irv_rounds` / :func:`irv_transfers` / :func:`irv_ties` - the
  instant-runoff count a result carries, strictly checked: the rounds, where
  each eliminated candidate's ballots went (and how many were exhausted),
  and every tie for elimination with how it was settled.
* :func:`tie_report` - the order the seed puts the candidates in, the pairs
  that tie head to head, and under which rules that order decided something.

From a pairwise matrix alone everything works except what needs the ballots:
the two ranking rules, the instant-runoff rounds, and the single-peaked test.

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

Truncated ballots
-----------------
The single-peaked test and the median voter are about the *complete*
rankings only.  Ballots that leave a candidate out are counted
(``ballots - complete_ballots``) and set aside, and the Condorcet winner the
theorem is checked against is that of the complete ballots.  The reason is
that the theorem does not survive truncation.  Three voters who each name
only their favourite, A, B and C, "fit" the line A - B - C in the only sense
available (every ballot's top choices form one stretch of the line) and the
middle voter's favourite is B; but a ballot that leaves two candidates off
expresses no preference between them, so B against A is 1 - 1 and B is not
the Condorcet winner.  A check that counted such ballots as single-peaked
would report the theorem as broken when nothing is wrong.

Is the test exact, and what does it cost
----------------------------------------
``single_peaked`` is exact for every number of candidates the package allows
(2 to 64), not a heuristic: it is True exactly when some axis fits every
complete ballot, and the result says so (``verdict == "exact"``).  What can
be approximate is something else: the *best* axis of a profile that is not
single-peaked (``search``, below).

* "Single-peaked" is proved by the axis itself, which is constructed by
  :func:`medivote.tally.find_single_peaked_axis` and checked against every
  ballot before it is returned.
* "Not single-peaked" is the construction running into a contradiction.
  The construction is a complete decision procedure (it makes only forced
  placements, plus one free choice between mirror images), so this is a
  proof too, but one that rests on the code being right.  The evidence:
  tests/unit/test_review_tally.py compares it with trying every axis (up to
  8 candidates), with an exhaustive backtracking search over axes (up to 12)
  and with the forbidden-substructure characterisation of Ballester and
  Haeringer (up to 32), on profiles built to sit on the boundary, and for
  four candidates on every pair of rankings.  In addition, whenever the
  search below comes across an axis that fits every ballot, the report says
  "single-peaked" with that axis, whatever the construction said.

With ``n`` candidates (at most 64), ``b`` ballots and ``d`` distinct
complete rankings among them, :func:`single_peaked_report` takes
``O(n * b)`` steps to check and group the ballots, ``O(n * d * log d)`` to
sort the distinct rankings, ``O(n * n * d)`` for the pairwise count and
``O(n * d)`` for the verdict (the construction places at least one candidate
per pass and follows each distinct ranking once from the bottom up).  The
search below runs only when the verdict is "not single-peaked" and is
bounded as described; nothing here grows faster than that in ``n``.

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
possible share, not the best itself.  The exhaustive search scores at most
:data:`EXHAUSTIVE_WORK` (axis, distinct ranking) pairs at ``O(n)`` each, and
is therefore never used beyond eight candidates; the greedy search builds
an axis at most :data:`GREEDY_MAX_RANKINGS` times for at most that many
rankings, ``O(GREEDY_MAX_RANKINGS**2 * n)``, and then scores one axis,
``O(n * d)``.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from itertools import permutations
from typing import Any, Sequence

from ..errors import TallyError
from .ballots import MAX_BALLOTS, Ranking, check_candidate_count, group_rankings, normalise_rankings
from .condorcet import condorcet_winner, smith_set
from .median import find_single_peaked_axis, median_peak
from .pairwise import Matrix, has_preferences, pairwise_counts, validate_pairwise
from .rules import DEFAULT_RULE, RANKING_ONLY_RULES, RULES, TallyResult, tally
from .ties import check_tie_seed, positions, tie_order

EXHAUSTIVE_WORK = 60_000
GREEDY_MAX_RANKINGS = 64
MAX_MARGIN_LIMIT = 64

SOURCE_RANKINGS = "rankings"
SOURCE_PAIRWISE = "pairwise"
SEARCH_EXACT = "exact"  # single-peaked: the axis was constructed, nothing to search
SEARCH_EXHAUSTIVE = "exhaustive"
SEARCH_GREEDY = "greedy"
VERDICT_EXACT = "exact"  # ``single_peaked`` itself is always a decision, whatever ``search`` says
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
    * ``verdict`` - always ``"exact"``: ``single_peaked`` is a decision, for
      every number of candidates the package allows, never the outcome of a
      bounded search.  ``True`` is proved by ``axis`` (anybody can check a
      line against the ballots); ``False`` means the construction in
      :func:`medivote.tally.find_single_peaked_axis`, which is a complete
      decision procedure, found a contradiction, and no line the search
      below came across fits every ballot either.  Only ``fitting_ballots``
      and ``axis`` of a profile that is *not* single-peaked depend on
      ``search``.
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

    @property
    def verdict(self) -> str:
        """How far ``single_peaked`` can be trusted: always :data:`VERDICT_EXACT` (see the class docstring)."""
        return VERDICT_EXACT

    @property
    def best_axis_is_optimal(self) -> bool:
        """False only after a greedy search: ``fitting_ballots`` is then a lower bound on the best possible."""
        return self.search != SEARCH_GREEDY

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
            "verdict": self.verdict,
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
    (:mod:`medivote.tally.median`), and the theorem fails for truncated ones.
    See the module docstring for that, for the median convention with an
    even number of voters, for the cost, and for the bound on the search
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
        if fit == len(complete):
            # The construction said "no line" and the search then found one that fits every ballot.
            # No such profile is known (tests/unit/test_review_tally.py compares the construction with
            # three independent deciders); should one exist, the line is the proof and it wins.
            axis = best
    if axis is None:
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
    ``result.n_candidates`` candidates: every round must account for every
    ballot, state the right threshold, eliminate a candidate with the fewest
    votes, never take a vote away from a candidate still standing, and the
    count must stop exactly when somebody has more than half of the ballots
    still counting (or is the only one left, or nobody is ranked at all).
    What cannot be checked without the ballots is where each ballot went.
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
    total: int | None = None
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
        exhausted = _count(entry["exhausted"], "exhausted")
        if total is None:
            total = votes + exhausted
        if votes + exhausted != total or total > MAX_BALLOTS:
            raise TallyError("an instant-runoff round does not account for every ballot")
        if _count(entry["threshold"], "threshold") != votes // 2 + 1:
            raise TallyError("an instant-runoff round states the wrong number of votes needed to win")
        top = max(counts[c] for c in standing) if standing else 0
        decided = votes == 0 or 2 * top > votes or len(standing) == 1
        if decided != last or (votes == 0 and number != 1):
            raise TallyError("an instant-runoff count must stop exactly when a candidate has a majority")
        if eliminated is not None:
            if counts[eliminated] != min(counts[c] for c in standing):
                raise TallyError("an instant-runoff round eliminates a candidate who did not have the fewest votes")
            gone.add(eliminated)
        if out:
            before = out[-1]
            if exhausted < before["exhausted"] or any(
                counts[c] < before["counts"][c] for c in standing
            ):
                raise TallyError("an instant-runoff round does not follow from the one before")
        out.append(
            {
                "continuing": votes,
                "counts": [None if value is None else int(value) for value in counts],
                "eliminated": eliminated,
                "exhausted": exhausted,
                "round": number,
                "threshold": votes // 2 + 1,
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


# -- the instant runoff, transfer by transfer ---------------------------------


@dataclass(frozen=True)
class Transfer:
    """Where one eliminated candidate's ballots went.

    ``votes`` ballots counted for ``eliminated`` in round ``round``.  In the
    next round ``to[c]`` of them count for candidate ``c`` (``None`` for a
    candidate who is no longer standing, ``eliminated`` included) and
    ``exhausted`` of them count for nobody.  ``sum(to) + exhausted == votes``.
    """

    round: int
    eliminated: int
    votes: int
    to: tuple[int | None, ...]
    exhausted: int

    def to_obj(self) -> dict[str, Any]:
        return {
            "eliminated": self.eliminated,
            "exhausted": self.exhausted,
            "round": self.round,
            "to": list(self.to),
            "votes": self.votes,
        }


def _transfers(rounds: Sequence[dict[str, Any]]) -> tuple[Transfer, ...]:
    out: list[Transfer] = []
    for entry, after in zip(rounds, rounds[1:]):
        gone: int = entry["eliminated"]
        gains = tuple(
            None if after["counts"][c] is None else after["counts"][c] - entry["counts"][c]
            for c in range(len(entry["counts"]))
        )
        lost = after["exhausted"] - entry["exhausted"]
        votes: int = entry["counts"][gone]
        if sum(gain for gain in gains if gain is not None) + lost != votes:
            raise TallyError("an instant-runoff round does not follow from the one before")
        out.append(Transfer(entry["round"], gone, votes, gains, lost))
    return tuple(out)


def irv_transfers(result: TallyResult) -> tuple[Transfer, ...] | None:
    """One :class:`Transfer` per elimination, in order, or ``None`` if the result carries no instant runoff.

    Exactly one candidate is eliminated per round, so the difference between
    two consecutive rounds is the eliminated candidate's ballots moving on.
    Raises :class:`TallyError` for a malformed count (:func:`irv_rounds`).
    """
    rounds = irv_rounds(result)
    return None if rounds is None else _transfers(rounds)


@dataclass(frozen=True)
class RoundTie:
    """A tie for the fewest votes in one instant-runoff round.

    ``tied`` shared the fewest votes (``votes`` each).  ``still_tied`` are
    those among them that the earlier rounds could not separate either: one
    candidate when ``tie_break == "earlier_rounds"``, and when it is
    ``"seed"`` the candidates between whom the tie-break order decided.
    ``eliminated`` is the member of ``still_tied`` that went out.  Both
    tuples are in ascending candidate index.
    """

    round: int
    votes: int
    tied: tuple[int, ...]
    still_tied: tuple[int, ...]
    tie_break: str
    eliminated: int

    def to_obj(self) -> dict[str, Any]:
        return {
            "eliminated": self.eliminated,
            "round": self.round,
            "still_tied": list(self.still_tied),
            "tie_break": self.tie_break,
            "tied": list(self.tied),
            "votes": self.votes,
        }


def _round_ties(rounds: Sequence[dict[str, Any]]) -> tuple[RoundTie, ...]:
    out: list[RoundTie] = []
    for index, entry in enumerate(rounds):
        gone = entry["eliminated"]
        if gone is None:
            if entry["tie_break"] != "none":
                raise TallyError("the last instant-runoff round eliminates nobody, so it breaks no tie")
            continue
        counts = entry["counts"]
        fewest = counts[gone]
        tied = [c for c in range(len(counts)) if counts[c] == fewest]
        still = list(tied)
        # The rule of medivote.tally.irv: look back one round at a time, keeping the fewest each time.
        for earlier in reversed(rounds[:index]):
            if len(still) == 1:
                break
            fewest_then = min(earlier["counts"][c] for c in still)
            still = [c for c in still if earlier["counts"][c] == fewest_then]
        how = "none" if len(tied) == 1 else "earlier_rounds" if len(still) == 1 else "seed"
        if entry["tie_break"] != how or gone not in still:
            raise TallyError("an instant-runoff round does not break its tie the way the rule says")
        if how != "none":
            out.append(RoundTie(entry["round"], fewest, tuple(tied), tuple(still), how, gone))
    return tuple(out)


def irv_ties(result: TallyResult) -> tuple[RoundTie, ...] | None:
    """The instant-runoff rounds in which candidates tied for elimination, or ``None`` without a count.

    Recomputed from the round counts and checked against each round's own
    ``tie_break`` field; :class:`TallyError` if they disagree.
    """
    rounds = irv_rounds(result)
    return None if rounds is None else _round_ties(rounds)


# -- head-to-head winner against instant-runoff winner ------------------------

AGREEMENT_SAME = "same"
AGREEMENT_DIFFERENT = "different"
AGREEMENT_NO_CONDORCET_WINNER = "no_condorcet_winner"
AGREEMENT_NO_PREFERENCES = "no_preferences"
AGREEMENT_NO_RUNOFF = "no_runoff_count"
AGREEMENTS: tuple[str, ...] = (
    AGREEMENT_SAME,
    AGREEMENT_DIFFERENT,
    AGREEMENT_NO_CONDORCET_WINNER,
    AGREEMENT_NO_PREFERENCES,
    AGREEMENT_NO_RUNOFF,
)


@dataclass(frozen=True)
class WinnerAgreement:
    """Is the head-to-head (Condorcet) winner also the instant-runoff winner?

    ``status`` is one of

    * ``"same"`` - there is a Condorcet winner and the instant runoff elects
      that candidate;
    * ``"different"`` - there is a Condorcet winner and the instant runoff
      elects somebody else.  The instant runoff then eliminated the
      Condorcet winner, in round ``squeezed_round`` with ``squeezed_votes``
      votes while ``squeezed_standing`` candidates were still standing (never
      fewer than three), the tie there settled by ``squeezed_tie_break``
      (``"none"`` when there was no tie).  ``preferred`` and ``against`` are
      the numbers of ballots that prefer the Condorcet winner to the
      instant-runoff winner and the reverse.  This is what is called a
      *centre squeeze* when the candidate squeezed out stands between the
      others;
    * ``"no_condorcet_winner"`` - nobody wins every head-to-head contest, so
      there is nothing to compare the instant-runoff winner with;
    * ``"no_preferences"`` - no ballot prefers anyone to anyone: neither
      winner exists;
    * ``"no_runoff_count"`` - only a pairwise matrix was supplied, so there
      is no instant runoff (``condorcet_winner`` is still reported).

    Fields that do not apply are ``None``.
    """

    status: str
    condorcet_winner: int | None
    irv_winner: int | None
    squeezed_round: int | None
    squeezed_votes: int | None
    squeezed_standing: int | None
    squeezed_tie_break: str | None
    preferred: int | None
    against: int | None

    def to_obj(self) -> dict[str, Any]:
        return {
            "against": self.against,
            "condorcet_winner": self.condorcet_winner,
            "irv_winner": self.irv_winner,
            "preferred": self.preferred,
            "squeezed_round": self.squeezed_round,
            "squeezed_standing": self.squeezed_standing,
            "squeezed_tie_break": self.squeezed_tie_break,
            "squeezed_votes": self.squeezed_votes,
            "status": self.status,
        }


def winner_agreement(result: TallyResult) -> WinnerAgreement:
    """Compare the Condorcet winner with the instant-runoff winner of a counted result.

    Everything is recomputed from ``result.pairwise`` and the rounds under
    ``result.details["irv"]``; the result's own ``condorcet_winner``,
    ``irv_winner`` and ``winners_agree`` must say the same.

    Three things cannot happen in a real count, and a result that shows one
    is refused: a Condorcet winner the instant runoff neither elects nor
    eliminates (whoever has more than half of the ballots still counting
    beats every candidate still standing head to head); an instant-runoff
    winner when no ballot expresses a preference; and no instant-runoff
    winner when some ballot does.

    Raises :class:`TallyError` for those and for any malformed result.
    """
    rounds = irv_rounds(result)
    n = check_candidate_count(result.n_candidates)
    matrix = validate_pairwise(result.pairwise, n)
    champion = condorcet_winner(matrix)
    if result.condorcet_winner != champion or isinstance(result.condorcet_winner, bool):
        raise TallyError("the result's Condorcet winner does not match its pairwise matrix")
    nothing = (None, None, None, None, None, None)
    if rounds is None:
        if result.irv_winner is not None or result.winners_agree is not None:
            raise TallyError("the result names an instant-runoff winner without a count")
        return WinnerAgreement(AGREEMENT_NO_RUNOFF, champion, None, *nothing)
    last = rounds[-1]
    runoff: int | None = None
    if last["continuing"] > 0:
        runoff = max(range(n), key=lambda c: (-1 if last["counts"][c] is None else last["counts"][c], -c))
    if result.irv_winner != runoff or isinstance(result.irv_winner, bool):
        raise TallyError("the result's instant-runoff winner does not match its count")
    agree = None if champion is None or runoff is None else champion == runoff
    if result.winners_agree is not agree:
        raise TallyError("the result's winners_agree flag does not match its winners")
    if (runoff is not None) != has_preferences(matrix):
        raise TallyError("the instant-runoff count and the pairwise matrix are not from the same ballots")
    if runoff is None:
        return WinnerAgreement(AGREEMENT_NO_PREFERENCES, None, None, *nothing)
    if champion is None:
        return WinnerAgreement(AGREEMENT_NO_CONDORCET_WINNER, None, runoff, *nothing)
    if champion == runoff:
        return WinnerAgreement(AGREEMENT_SAME, champion, runoff, *nothing)
    for entry in rounds:
        if entry["eliminated"] == champion:
            standing = sum(1 for value in entry["counts"] if value is not None)
            if standing < 3:
                break
            return WinnerAgreement(
                AGREEMENT_DIFFERENT,
                champion,
                runoff,
                entry["round"],
                entry["counts"][champion],
                standing,
                entry["tie_break"],
                matrix[champion][runoff],
                matrix[runoff][champion],
            )
    raise TallyError("the instant-runoff count and the pairwise matrix are not from the same ballots")


# -- ties and the seed --------------------------------------------------------


@dataclass(frozen=True)
class RuleTie:
    """Whether the tie-break order decided anything under one rule, and whether it may have decided the winner."""

    rule: str
    tie_broken: bool
    winner_tie_broken: bool

    def to_obj(self) -> dict[str, Any]:
        return {"rule": self.rule, "tie_broken": self.tie_broken, "winner_tie_broken": self.winner_tie_broken}


@dataclass(frozen=True)
class TieReport:
    """The outcome of :func:`tie_report`.

    * ``order`` - the tie-break order the seed gives, most favoured first
      (:func:`medivote.tally.tie_order`).  In every exact tie the candidate
      earlier in it gets the better outcome.
    * ``pairwise_ties`` - the pairs ``(i, j)``, ``i < j``, that tie head to
      head.
    * ``rules`` - one :class:`RuleTie` per rule that could be counted, in the
      order of ``RULES``.
    * ``irv_ties`` - the instant-runoff rounds with a tie for elimination
      (empty without rankings).  Where the seed decided, the eliminated
      candidate is the member of ``still_tied`` that comes last in
      ``order``; :func:`tie_report` checks that.
    * ``irv_ranking_tie_break`` - how ties among the last round's losers
      were ordered in the instant-runoff order of finish (``None`` without
      rankings).
    """

    n_candidates: int
    order: tuple[int, ...]
    pairwise_ties: tuple[tuple[int, int], ...]
    rules: tuple[RuleTie, ...]
    irv_ties: tuple[RoundTie, ...]
    irv_ranking_tie_break: str | None

    def __post_init__(self) -> None:
        n = check_candidate_count(self.n_candidates)
        if not isinstance(self.order, tuple) or len(_candidates(self.order, n, "the tie-break order")) != n:
            raise TallyError("the tie-break order must list every candidate exactly once")
        if not isinstance(self.pairwise_ties, tuple) or not isinstance(self.rules, tuple):
            raise TallyError("a tie report holds tuples")
        for pair in self.pairwise_ties:
            if not isinstance(pair, tuple) or len(pair) != 2 or len(_candidates(pair, n, "a tied pair")) != 2:
                raise TallyError("a tied pair is two different candidates")
            if pair[0] > pair[1]:
                raise TallyError("a tied pair lists the lower index first")
        seen: list[str] = []
        for entry in self.rules:
            if not isinstance(entry, RuleTie) or entry.rule not in RULES or entry.rule in seen:
                raise TallyError("a tie report lists an unknown or repeated rule")
            _flag(entry.tie_broken, "tie_broken")
            _flag(entry.winner_tie_broken, "winner_tie_broken")
            seen.append(entry.rule)
        if not isinstance(self.irv_ties, tuple) or any(not isinstance(tie, RoundTie) for tie in self.irv_ties):
            raise TallyError("a tie report's instant-runoff ties must be RoundTie records")
        if self.irv_ranking_tie_break is not None and self.irv_ranking_tie_break not in _TIE_BREAKS:
            raise TallyError("unknown kind of tie-break")

    @property
    def any_tie_broken(self) -> bool:
        return any(entry.tie_broken for entry in self.rules)

    def to_obj(self) -> dict[str, Any]:
        return {
            "irv_ranking_tie_break": self.irv_ranking_tie_break,
            "irv_ties": [tie.to_obj() for tie in self.irv_ties],
            "n_candidates": self.n_candidates,
            "order": list(self.order),
            "pairwise_ties": [list(pair) for pair in self.pairwise_ties],
            "rules": [entry.to_obj() for entry in self.rules],
        }


def tie_report(
    n: int,
    *,
    rankings: Sequence[Sequence[int]] | None = None,
    pairwise: Sequence[Sequence[int]] | None = None,
    tie_seed: bytes,
    allow_unseeded: bool = False,
) -> TieReport:
    """Every exact tie in a count and how the seed's order settled it.

    Arguments as for :func:`compare_rules`.  Raises :class:`TallyError` for
    anything :func:`medivote.tally.tally` would refuse, and if a
    seed-broken elimination does not follow ``tie_order(n, tie_seed)``
    (which would be a fault in this package).
    """
    count = check_candidate_count(n)
    check_tie_seed(tie_seed, allow_unseeded)
    if (rankings is None) == (pairwise is None):
        raise TallyError("give exactly one of rankings and pairwise")
    order = tie_order(count, tie_seed, allow_unseeded=allow_unseeded)
    rules: list[RuleTie] = []
    base: TallyResult | None = None
    for rule in RULES:
        if pairwise is not None and rule in RANKING_ONLY_RULES:
            continue
        result = tally(
            rule, count, rankings=rankings, pairwise=pairwise, tie_seed=tie_seed, allow_unseeded=allow_unseeded
        )
        base = result
        rules.append(RuleTie(rule, result.tie_broken, bool(result.details["winner_tie_broken"])))
    assert base is not None  # RULES holds rules that need only a matrix
    matrix = base.pairwise
    ties = tuple((i, j) for i in range(count) for j in range(i + 1, count) if matrix[i][j] == matrix[j][i])
    round_ties = irv_ties(base) or ()
    place = positions(order)
    for tie in round_ties:
        if tie.tie_break == "seed" and tie.eliminated != max(tie.still_tied, key=lambda c: place[c]):
            raise TallyError("internal error: a tied elimination does not follow the tie-break order")
    ranking_tie = None if rankings is None else str(base.details["irv"]["ranking_tie_break"])
    return TieReport(count, order, ties, tuple(rules), round_ties, ranking_tie)
