"""Condorcet methods, all computed from the pairwise matrix alone.

Throughout, ``i`` *beats* ``j`` when strictly more ballots prefer ``i`` to
``j`` than the reverse (``m[i][j] > m[j][i]``), and the *strength* of that
victory is its **winning votes**, ``m[i][j]``, the number of ballots on the
winning side.  (With complete rankings, ordering victories by winning votes
or by margin is the same thing.  They differ only with truncated ballots,
where winning votes do not let a victory look stronger merely because the
losing side's supporters left the winner unranked.)

* :func:`condorcet_winner` - the candidate who beats every other, if any.
* :func:`smith_set` - the smallest set whose members all beat every outsider.
* :func:`ranked_pairs` - Tideman: lock victories in, strongest first, skipping
  any that would contradict those already locked.
* :func:`schulze` - compare the strongest (widest) paths between candidates.
* :func:`minimax` - the candidate whose worst defeat is smallest.
* :func:`copeland` - victories minus defeats.

All four rules elect the Condorcet winner whenever there is one.  Each takes
a ``tie_seed`` and resolves exact ties with
:func:`medivote.tally.ties.tie_order` (earlier in that order is better); the
docstrings say precisely where.  ``tie_broken`` is True when that order
decided anything in the outcome, including the order of two losers;
``details["winner_tie_broken"]`` is True only when it may have decided the
winner, and when it is False the winner is the same for every seed.  When the
matrix is all zero (no ballot prefers anyone to anyone) there is no winner
and no ranking.

Which variants these are
------------------------
Each of these rules exists in several published forms.  They all coincide
when every ballot ranks every candidate and no two victories are equally
strong; otherwise they can elect different candidates.  What is implemented
here, against the common alternatives (worked examples for every line are in
docs/TALLY_RULES.md and tests/unit/test_tally_review.py):

* **Unranked candidates** count as below every ranked one
  (:mod:`medivote.tally.pairwise`), not as "no opinion".
* **Strength of a victory: winning votes**, for ranked pairs, Schulze and
  minimax alike.  Not margins (``m[i][j] - m[j][i]``), not ratios.  Two
  victories with the same winning votes are *equally strong whatever their
  losing sides*: the finer orderings that put the victory with the smaller
  losing side first (Schulze's own definition of "winning votes"; Maximize
  Affirmed Majorities) are not applied.  That finer ordering can never
  change a winner these functions determine without the seed; it would only
  settle some of the cases they hand to the tie-break order.
* **Ranked pairs.**  Pairwise ties are not ranked or locked at all.  Equal
  victories are locked together when they do not contradict one another, and
  otherwise in the order given by the tie-break order of the candidates
  (winner earliest first, then loser latest first).  This is one fixed
  order, in the spirit of Tideman's "tie-breaking ranking of candidates";
  it is not the "parallel universes" rule that would declare every candidate
  who wins under *some* order a joint winner, and not a random ballot.
* **Schulze.**  Paths are built from victories only and compared by their
  weakest victory; ``i`` is ranked above ``j`` when ``p[i][j] > p[j][i]``.
  Candidates this leaves unordered are ordered by the tie-break order, not
  by Schulze's own tie-breaking procedure (which draws random ballots).
* **Minimax.**  The score is the winning votes of the worst *defeat*, and 0
  for an unbeaten candidate.  The two other published forms are the worst
  margin and the largest "pairwise opposition" (the most votes against,
  whether or not that contest was lost); the latter does not always elect a
  Condorcet winner.
* **Copeland.**  Victories minus defeats, which is the same order as "one
  point per victory, half a point per tie".  Counting a tie as a full
  victory, or as nothing, are different rules.  No secondary score (such as
  Borda) is used among candidates with equal scores: they are tied.

Properties worth knowing before choosing one: minimax can elect a candidate
outside the Smith set, even one who loses to every other candidate head to
head; ranked pairs, Schulze and Copeland cannot.  Copeland ties far more
often than the others.
"""

from __future__ import annotations

from typing import Any, Sequence

from ..errors import TallyError
from .pairwise import Matrix, has_preferences, validate_pairwise
from .ties import RuleOutcome, linear_extension, positions, rank_by_score, tie_order


def _checked(matrix: Any) -> Matrix:
    if not isinstance(matrix, (list, tuple)):
        raise TallyError("a pairwise matrix must be a list or tuple of rows")
    return validate_pairwise(matrix, len(matrix))


# -- Condorcet winner and Smith set ------------------------------------------


def find_condorcet_winner(m: Sequence[Sequence[int]]) -> int | None:
    n = len(m)
    for i in range(n):
        if all(m[i][j] > m[j][i] for j in range(n) if j != i):
            return i
    return None


def condorcet_winner(matrix: Sequence[Sequence[int]]) -> int | None:
    """The candidate who strictly beats every other candidate, or ``None``.

    A pairwise tie is not a victory, so a candidate who only ties someone is
    not a Condorcet winner.
    """
    return find_condorcet_winner(_checked(matrix))


def find_smith_set(m: Sequence[Sequence[int]]) -> tuple[int, ...]:
    # ``reach[i]`` is the set (as a bit mask) of candidates that ``i`` can get
    # to through "beats or ties" steps.  That relation is complete, so its
    # strongly connected components form a chain; the top one is the Smith set
    # and it is exactly the candidates that reach everybody.
    n = len(m)
    reach = [sum(1 << j for j in range(n) if j == i or m[i][j] >= m[j][i]) for i in range(n)]
    for k in range(n):
        via = 1 << k
        for i in range(n):
            if reach[i] & via:
                reach[i] |= reach[k]
    everyone = (1 << n) - 1
    return tuple(i for i in range(n) if reach[i] == everyone)


def smith_set(matrix: Sequence[Sequence[int]]) -> tuple[int, ...]:
    """The smallest non-empty set whose members each beat every non-member.

    Returned in increasing index order.  It is the single Condorcet winner
    when there is one, and every candidate when the matrix is all zero.
    """
    return find_smith_set(_checked(matrix))


# -- Ranked pairs ------------------------------------------------------------


def _lock(reach: list[int], winner: int, loser: int) -> bool:
    """Add ``winner -> loser`` unless ``loser`` already leads to ``winner``.

    ``reach[a]`` is the bit mask of candidates below ``a`` in the locked
    order, including ``a`` itself.
    """
    if reach[loser] >> winner & 1:
        return False
    below = reach[loser]
    for a in range(len(reach)):
        if reach[a] >> winner & 1:
            reach[a] |= below
    return True


def count_ranked_pairs(m: Sequence[Sequence[int]], order: Sequence[int]) -> RuleOutcome:
    n = len(m)
    pos = positions(order)
    victories = sorted(
        ((m[i][j], i, j) for i in range(n) for j in range(n) if i != j and m[i][j] > m[j][i]),
        key=lambda v: (-v[0], v[1], v[2]),
    )
    reach = [1 << i for i in range(n)]
    locked = [[False] * n for _ in range(n)]
    record: list[dict[str, Any]] = []
    tie_broken = False
    start = 0
    while start < len(victories):
        end = start
        while end < len(victories) and victories[end][0] == victories[start][0]:
            end += 1
        group = victories[start:end]
        start = end
        # Victories of equal strength.  Those that contradict what is already
        # locked are skipped whatever the order.  If the others can all be
        # locked together the order within the group is irrelevant; only if
        # they contradict one another does the tie-break order decide.
        trial = list(reach)
        open_pairs = [(w, l) for _, w, l in group if not reach[l] >> w & 1]
        if all(_lock(trial, w, l) for w, l in open_pairs):
            reach = trial
            kept = set(open_pairs)
            for votes, w, l in group:
                locked[w][l] = (w, l) in kept
                record.append(_pair_record(m, w, l, locked[w][l]))
        else:
            tie_broken = True
            for votes, w, l in sorted(group, key=lambda v: (pos[v[1]], -pos[v[2]])):
                locked[w][l] = _lock(reach, w, l)
                record.append(_pair_record(m, w, l, locked[w][l]))
    # A Condorcet winner's victories are always locked (nothing can lead back to
    # a candidate nobody beats), so the seed cannot touch the winner then.
    # Otherwise it may have, if equal victories contradicted one another or
    # more than one candidate has no locked victory over them.
    unbeaten = [c for c in range(n) if not any(locked[i][c] for i in range(n))]
    details: dict[str, Any] = {
        "pairs": record,
        "smith_set": list(find_smith_set(m)),
        "strength": "winning_votes",
        "winner_tie_broken": find_condorcet_winner(m) is None and (tie_broken or len(unbeaten) > 1),
    }
    if not has_preferences(m):
        details["winner_tie_broken"] = False
        return RuleOutcome(None, (), False, details)
    ranking, order_used = linear_extension(locked, order)
    return RuleOutcome(ranking[0], ranking, tie_broken or order_used, details)


def _pair_record(m: Sequence[Sequence[int]], winner: int, loser: int, locked: bool) -> dict[str, Any]:
    return {"against": m[loser][winner], "locked": locked, "loser": loser, "votes": m[winner][loser], "winner": winner}


def ranked_pairs(
    matrix: Sequence[Sequence[int]], tie_seed: bytes = b"", *, allow_unseeded: bool = False
) -> RuleOutcome:
    """Tideman's ranked pairs.

    1. List every victory (``i`` beats ``j``) and sort by winning votes,
       largest first.  Pairwise ties are not victories and are not listed.
    2. Go down the list and *lock* each victory unless the locked victories
       already lead from its loser to its winner (it would close a cycle).
    3. The locked victories order the candidates; the one nobody is locked
       over is the winner.

    Ties.  Victories with equal winning votes are taken together.  If all of
    them that do not contradict the stronger, already locked victories can be
    locked at once, their order does not matter and no tie-break is used.
    Otherwise they are processed in this order: first the victory whose
    *winner* is earliest in the tie-break order; among victories of the same
    winner, first the one whose *loser* is latest in the tie-break order
    (which fixes the order of the record; victories of one winner can never
    block each other); and ``tie_broken`` is set.  Finally, if the locked
    victories leave two candidates unordered (possible only when they tie
    pairwise), the ranking takes, among the candidates no remaining candidate
    is locked over, the one earliest in the tie-break order, and
    ``tie_broken`` is set.

    ``details["pairs"]`` lists every victory in the order processed with
    whether it was locked.  ``details["winner_tie_broken"]`` is False when
    there is a Condorcet winner, or when no equal victories contradicted one
    another and exactly one candidate has no locked victory over them; then
    the winner is the same for every seed.
    """
    m = _checked(matrix)
    return count_ranked_pairs(m, tie_order(len(m), tie_seed, allow_unseeded=allow_unseeded))


# -- Schulze -----------------------------------------------------------------


def strongest_paths(m: Sequence[Sequence[int]]) -> list[list[int]]:
    """Schulze path strengths: ``p[i][j]`` is the strength of the strongest
    path of victories from ``i`` to ``j``, a path being as strong as its
    weakest victory, and 0 when there is no such path."""
    n = len(m)
    p = [[m[i][j] if i != j and m[i][j] > m[j][i] else 0 for j in range(n)] for i in range(n)]
    for k in range(n):
        row_k = p[k]
        for i in range(n):
            if i == k:
                continue
            through = p[i][k]
            if through == 0:
                continue
            row_i = p[i]
            for j in range(n):
                if j == i or j == k:
                    continue
                candidate = through if through < row_k[j] else row_k[j]
                if candidate > row_i[j]:
                    row_i[j] = candidate
    return p


def count_schulze(m: Sequence[Sequence[int]], order: Sequence[int]) -> RuleOutcome:
    n = len(m)
    p = strongest_paths(m)
    better = [[i != j and p[i][j] > p[j][i] for j in range(n)] for i in range(n)]
    potential = [i for i in range(n) if not any(better[j][i] for j in range(n))]
    details: dict[str, Any] = {
        "potential_winners": potential,
        "smith_set": list(find_smith_set(m)),
        "strength": "winning_votes",
        "strengths": p,
        "winner_tie_broken": len(potential) > 1,
    }
    if not has_preferences(m):
        details["winner_tie_broken"] = False
        return RuleOutcome(None, (), False, details)
    ranking, order_used = linear_extension(better, order)
    return RuleOutcome(ranking[0], ranking, order_used, details)


def schulze(
    matrix: Sequence[Sequence[int]], tie_seed: bytes = b"", *, allow_unseeded: bool = False
) -> RuleOutcome:
    """The Schulze method (beatpath), winning votes.

    ``p[i][j]`` is the strength of the strongest path from ``i`` to ``j``
    (:func:`strongest_paths`).  ``i`` is *better than* ``j`` when
    ``p[i][j] > p[j][i]``; this relation is transitive.  The potential
    winners are the candidates nobody is better than.

    Ties.  The winner is the potential winner earliest in the tie-break
    order.  The ranking is built the same way: repeatedly take, among the
    candidates not yet placed that no unplaced candidate is better than, the
    one earliest in the tie-break order.  ``tie_broken`` is set if at any step
    there was more than one to choose from.

    ``details["strengths"]`` is the matrix ``p``, and
    ``details["winner_tie_broken"]`` is True exactly when there is more than
    one potential winner.
    """
    m = _checked(matrix)
    return count_schulze(m, tie_order(len(m), tie_seed, allow_unseeded=allow_unseeded))


# -- Minimax -----------------------------------------------------------------


def count_minimax(m: Sequence[Sequence[int]], order: Sequence[int]) -> RuleOutcome:
    n = len(m)
    scores = [max((m[j][i] for j in range(n) if j != i and m[j][i] > m[i][j]), default=0) for i in range(n)]
    ranking, tie_used, leaders = rank_by_score(scores, order, highest_first=False)
    details: dict[str, Any] = {
        "leaders": leaders,
        "scores": scores,
        "smith_set": list(find_smith_set(m)),
        "strength": "winning_votes",
        "winner_tie_broken": len(leaders) > 1,
    }
    if not has_preferences(m):
        details["winner_tie_broken"] = False
        return RuleOutcome(None, (), False, details)
    return RuleOutcome(ranking[0], ranking, tie_used, details)


def minimax(
    matrix: Sequence[Sequence[int]], tie_seed: bytes = b"", *, allow_unseeded: bool = False
) -> RuleOutcome:
    """Minimax (Simpson-Kramer), winning votes.

    A candidate's score is the winning votes of their worst defeat: the
    largest ``m[j][i]`` over the candidates ``j`` that beat ``i``, or 0 for a
    candidate nobody beats.  The lowest score wins and the ranking is by
    increasing score.

    Ties.  Candidates with equal scores are ordered by the tie-break order,
    earlier first, and ``tie_broken`` is set whenever two candidates share a
    score.  ``details["leaders"]`` lists the candidates with the lowest score:
    the winner was decided by the tie-break order exactly when there is more
    than one, and that is what ``details["winner_tie_broken"]`` says.
    """
    m = _checked(matrix)
    return count_minimax(m, tie_order(len(m), tie_seed, allow_unseeded=allow_unseeded))


# -- Copeland ----------------------------------------------------------------


def count_copeland(m: Sequence[Sequence[int]], order: Sequence[int]) -> RuleOutcome:
    n = len(m)
    wins = [sum(1 for j in range(n) if j != i and m[i][j] > m[j][i]) for i in range(n)]
    losses = [sum(1 for j in range(n) if j != i and m[i][j] < m[j][i]) for i in range(n)]
    scores = [wins[i] - losses[i] for i in range(n)]
    ranking, tie_used, leaders = rank_by_score(scores, order, highest_first=True)
    details: dict[str, Any] = {
        "leaders": leaders,
        "losses": losses,
        "scores": scores,
        "smith_set": list(find_smith_set(m)),
        "ties": [n - 1 - wins[i] - losses[i] for i in range(n)],
        "winner_tie_broken": len(leaders) > 1,
        "wins": wins,
    }
    if not has_preferences(m):
        details["winner_tie_broken"] = False
        return RuleOutcome(None, (), False, details)
    return RuleOutcome(ranking[0], ranking, tie_used, details)


def copeland(
    matrix: Sequence[Sequence[int]], tie_seed: bytes = b"", *, allow_unseeded: bool = False
) -> RuleOutcome:
    """Copeland's method.

    A candidate's score is the number of candidates they beat minus the number
    that beat them (pairwise ties count for neither; this orders candidates
    exactly as "one point per victory, half a point per tie" does).  The
    highest score wins and the ranking is by decreasing score.

    Ties.  Candidates with equal scores are ordered by the tie-break order,
    earlier first, and ``tie_broken`` is set whenever two candidates share a
    score.  ``details["leaders"]`` lists the candidates with the highest
    score: the winner was decided by the tie-break order exactly when there is
    more than one, and that is what ``details["winner_tie_broken"]`` says.
    """
    m = _checked(matrix)
    return count_copeland(m, tie_order(len(m), tie_seed, allow_unseeded=allow_unseeded))
