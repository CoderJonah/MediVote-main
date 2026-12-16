"""The pairwise matrix: how many ballots rank ``i`` strictly above ``j``.

``matrix[i][j]`` counts the ballots that prefer candidate ``i`` to candidate
``j``.  A ballot prefers ``i`` to ``j`` when it ranks ``i`` and either ranks
``j`` later or does not rank ``j`` at all.  It expresses no preference between
two candidates it leaves unranked, so with truncated or blank ballots
``matrix[i][j] + matrix[j][i]`` can be smaller than the number of ballots.
The diagonal is zero.

Every Condorcet rule and the Borda count can be computed from this matrix
alone, which is what lets the ``pairwise`` ballot mode tally an election
without ever opening an individual ballot.

**Unranked candidates: which convention this is.**  A candidate a ballot
leaves out is counted as ranked *below* every candidate it lists (and tied
with the others it leaves out).  The common alternative, "no opinion", counts
a ballot only for pairs in which it lists both candidates; the two give
different matrices and can give different winners (worked example:
docs/TALLY_RULES.md, section 2, "Unranked candidates").  Equal ranks other than
that shared last place cannot be expressed: a ranking is a strict order of
the candidates it lists.
"""

from __future__ import annotations

from typing import Any, Sequence

from ..errors import TallyError
from .ballots import MAX_BALLOTS, Ranking, check_candidate_count, group_rankings, normalise_rankings

Matrix = tuple[tuple[int, ...], ...]


def pairwise_counts(grouped: Sequence[tuple[Ranking, int]], n: int) -> list[list[int]]:
    """Pairwise matrix of already validated, grouped rankings.

    ``i`` beats ``j`` on a ballot unless the ballot leaves ``i`` unranked or
    ranks ``j`` above ``i``, so ``matrix[i][j]`` is the number of ballots that
    rank ``i`` minus the number that rank ``j`` above ``i``.
    """
    ranked = [0] * n
    above = [[0] * n for _ in range(n)]
    for ranking, weight in grouped:
        for place, candidate in enumerate(ranking):
            ranked[candidate] += weight
            row = above[candidate]
            for better in ranking[:place]:
                row[better] += weight
    return [[0 if j == i else ranked[i] - above[i][j] for j in range(n)] for i in range(n)]


def pairwise_matrix(rankings: Sequence[Sequence[int]], n: int) -> list[list[int]]:
    """Validate ``rankings`` and return their ``n`` by ``n`` pairwise matrix."""
    return pairwise_counts(group_rankings(normalise_rankings(rankings, n)), n)


def validate_pairwise(matrix: Any, n: int, total: int | None = None) -> Matrix:
    """Check that ``matrix`` could be the pairwise matrix of some ballots.

    Returns the matrix as a tuple of tuples.  Raises :class:`TallyError`
    unless all of the following hold:

    * it is ``n`` rows of ``n`` integers (``bool`` is not an integer), each in
      ``[0, MAX_BALLOTS]``, with a zero diagonal;
    * for every pair, ``matrix[i][j] + matrix[j][i]`` is at most ``total``
      when ``total`` (the number of ballots) is given, and at most
      ``MAX_BALLOTS`` in any case: a ballot prefers at most one of the two;
    * for every three candidates, neither way round the triangle outweighs
      the other by more than two to one:
      ``m[i][j] + m[j][k] + m[k][i] <= 2 * (m[j][i] + m[k][j] + m[i][k])``
      and the same with the two sides swapped.  A single ballot adds (1, 2) or
      (2, 1) to those two sums if it orders all three, (1, 1) if it ranks one
      of them above two unranked ones and (0, 0) otherwise, so no set of
      ballots can break this: it is the tallied form of "a ranking has no
      cycle".

    These conditions are necessary, not sufficient: passing does not prove
    that a matching set of ballots exists.
    """
    check_candidate_count(n)
    if total is not None:
        if isinstance(total, bool) or not isinstance(total, int):
            raise TallyError("the ballot total must be an integer")
        if not 0 <= total <= MAX_BALLOTS:
            raise TallyError("the ballot total is out of range")
    if not isinstance(matrix, (list, tuple)) or len(matrix) != n:
        raise TallyError("a pairwise matrix needs one row per candidate")
    rows: list[tuple[int, ...]] = []
    for row in matrix:
        if not isinstance(row, (list, tuple)) or len(row) != n:
            raise TallyError("a pairwise matrix needs one column per candidate")
        for value in row:
            if isinstance(value, bool) or not isinstance(value, int):
                raise TallyError("pairwise counts must be integers")
            if not 0 <= value <= MAX_BALLOTS:
                raise TallyError("a pairwise count is out of range")
        rows.append(tuple(int(value) for value in row))
    limit = MAX_BALLOTS if total is None else total
    for i in range(n):
        if rows[i][i] != 0:
            raise TallyError("the diagonal of a pairwise matrix must be zero")
        for j in range(i + 1, n):
            if rows[i][j] + rows[j][i] > limit:
                raise TallyError("a pair has more preferences than there are ballots")
    for i in range(n):
        for j in range(i + 1, n):
            ij, ji = rows[i][j], rows[j][i]
            for k in range(j + 1, n):
                one_way = ij + rows[j][k] + rows[k][i]
                other_way = ji + rows[k][j] + rows[i][k]
                if one_way > 2 * other_way or other_way > 2 * one_way:
                    raise TallyError("the pairwise matrix is not consistent with any set of rankings")
    return tuple(rows)


def pairwise_ballots(matrix: Sequence[Sequence[int]]) -> int:
    """The number of ballots a pairwise matrix accounts for.

    This is the largest ``matrix[i][j] + matrix[j][i]``.  It equals the number
    of ballots when every ranking is complete (as in the ``pairwise`` ballot
    mode); with truncated or blank ballots it is only a lower bound, because
    a matrix cannot show a ballot that left both candidates of a pair unranked.
    """
    n = len(matrix)
    return max((matrix[i][j] + matrix[j][i] for i in range(n) for j in range(i + 1, n)), default=0)


def has_preferences(matrix: Sequence[Sequence[int]]) -> bool:
    """False when no ballot prefers anyone to anyone (the matrix is all zero)."""
    return any(any(row) for row in matrix)
