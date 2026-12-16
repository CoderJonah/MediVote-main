"""The Borda count, from rankings and from a pairwise matrix.

**From rankings.**  On each ballot the candidate ranked first gets ``n - 1``
points, the second ``n - 2``, and so on: a candidate in place ``k`` (counting
from 0) gets ``n - 1 - k``, one point for every candidate the ballot puts
strictly below them.  A candidate the ballot does not rank gets 0 points from
it, and a blank ballot gives nobody anything.  For complete rankings this is
the usual Borda count.

**From a pairwise matrix.**  The score of candidate ``i`` is the sum of row
``i``: the total number of times ``i`` is preferred to somebody.  **This
equals the usual Borda count only for complete rankings.**  A matrix cannot
show which candidates a ballot left unranked, so the only truncated-ballot
convention it can reproduce is the one above (ranked candidates score as if
the ballot were complete, unranked candidates score 0).  It is *not* the
convention that shares the leftover points among the unranked candidates, nor
the "modified Borda count" that gives a ballot ranking ``k`` candidates only
``k`` points for its first place.

Because both functions use the same convention, the two scores are always
identical for the same ballots, truncated or not: an election counted from
opened rankings and one counted from the homomorphic pairwise totals of the
same ballots get the same Borda result.  The convention rewards truncation
(ranking only your favourite denies points to everyone else); that is a
property of the rule, not of this code.

**The alternatives, by name.**  For a ballot that ranks ``r`` of the ``n``
candidates:

* *this module*: the ranked candidates get ``n-1, n-2, ...`` as on a complete
  ballot, the unranked get 0;
* *modified Borda count*: the ranked candidates get ``r, r-1, ..., 1``, the
  unranked 0, so a short ballot carries less weight;
* *averaging* ("tournament style"): as this module for the ranked, and the
  unranked share equally the points not handed out, so every ballot hands
  out the same total;
* Borda's own scale ``n, n-1, ..., 1`` with 1 for an unranked candidate is
  this module's score plus one point per ballot: the same order.  Positional
  rules with other weights (Dowdall's ``1, 1/2, 1/3, ...`` used in Nauru) are
  different rules and are not offered.

All of them agree on complete ballots (up to that constant).  On truncated
ballots they can elect three different candidates from the same ballots.
With complete ballots, and with averaging, the Borda count never elects a
candidate who loses to every other candidate head to head; under this
module's convention (and under the modified count) bullet votes can make
such a candidate win.  See docs/TALLY_RULES.md, section 3.7.

Ties.  The highest score wins and the ranking is by decreasing score.
Candidates with equal scores are ordered by the tie-break order
(:func:`medivote.tally.ties.tie_order`), earlier first, and ``tie_broken`` is
set whenever two candidates share a score.  ``details["leaders"]`` lists the
candidates with the highest score: the winner was decided by the tie-break
order exactly when there is more than one, and that is what
``details["winner_tie_broken"]`` says.
"""

from __future__ import annotations

from typing import Any, Sequence

from ..errors import TallyError
from .ballots import group_rankings, normalise_rankings
from .pairwise import validate_pairwise
from .ties import RuleOutcome, rank_by_score, tie_order


def borda_scores(rankings: Sequence[Sequence[int]], n: int) -> list[int]:
    """Borda scores straight from the rankings (see the module docstring)."""
    grouped = group_rankings(normalise_rankings(rankings, n))
    scores = [0] * n
    for ranking, weight in grouped:
        for place, candidate in enumerate(ranking):
            scores[candidate] += weight * (n - 1 - place)
    return scores


def row_sums(m: Sequence[Sequence[int]]) -> list[int]:
    return [sum(row) for row in m]


def borda_scores_from_pairwise(matrix: Sequence[Sequence[int]]) -> list[int]:
    """Borda scores as the row sums of a pairwise matrix.

    Equal to the usual Borda count only for complete rankings; see the module
    docstring for what it means when ballots were truncated.
    """
    if not isinstance(matrix, (list, tuple)):
        raise TallyError("a pairwise matrix must be a list or tuple of rows")
    return row_sums(validate_pairwise(matrix, len(matrix)))


def count_borda(scores: Sequence[int], order: Sequence[int]) -> RuleOutcome:
    """Rank by Borda score.  All scores are zero exactly when no ballot ranks anybody."""
    ranking, tie_used, leaders = rank_by_score(scores, order, highest_first=True)
    details: dict[str, Any] = {"leaders": leaders, "scores": list(scores), "winner_tie_broken": len(leaders) > 1}
    if not any(scores):
        details["winner_tie_broken"] = False
        return RuleOutcome(None, (), False, details)
    return RuleOutcome(ranking[0], ranking, tie_used, details)


def borda(
    matrix: Sequence[Sequence[int]], tie_seed: bytes = b"", *, allow_unseeded: bool = False
) -> RuleOutcome:
    """Borda count from a pairwise matrix (row sums); see the module docstring."""
    scores = borda_scores_from_pairwise(matrix)
    return count_borda(scores, tie_order(len(scores), tie_seed, allow_unseeded=allow_unseeded))


def borda_from_rankings(
    rankings: Sequence[Sequence[int]], n: int, tie_seed: bytes = b"", *, allow_unseeded: bool = False
) -> RuleOutcome:
    """Borda count from rankings; always the same result as :func:`borda` on their pairwise matrix."""
    scores = borda_scores(rankings, n)
    return count_borda(scores, tie_order(n, tie_seed, allow_unseeded=allow_unseeded))
