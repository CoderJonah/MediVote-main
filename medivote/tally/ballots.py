"""Ranked ballots: what a valid ranking is, and helpers to normalise them.

Candidates are the indices ``0 .. n-1`` with ``2 <= n <= 64``.  A *ranking* is
a tuple of distinct candidate indices, most preferred first.  It may be
*truncated* (fewer than ``n`` entries): every candidate it does not mention is
treated as tied with the other unmentioned candidates, below every candidate
it does mention.  The empty ranking is a valid blank ballot: it counts as a
ballot but expresses no preference.

Nothing here (or anywhere in :mod:`medivote.tally`) uses floats, ``random``
or the iteration order of a ``dict`` or ``set``: a tally is part of consensus
and must come out byte-for-byte the same on every node.
"""

from __future__ import annotations

from collections import Counter
from typing import Any, Sequence

from ..errors import TallyError

MIN_CANDIDATES = 2
MAX_CANDIDATES = 64
# Bound on the number of ballots, so that every count, score and strength a
# rule reports (at most 63 * MAX_BALLOTS) stays far inside the canonical-JSON
# integer range of 2**53 - 1.
MAX_BALLOTS = 2**40

Ranking = tuple[int, ...]


def check_candidate_count(n: Any) -> int:
    """Return ``n`` if it is a legal number of candidates, else raise."""
    if isinstance(n, bool) or not isinstance(n, int):
        raise TallyError("the number of candidates must be an integer")
    if not MIN_CANDIDATES <= n <= MAX_CANDIDATES:
        raise TallyError(f"the number of candidates must be between {MIN_CANDIDATES} and {MAX_CANDIDATES}")
    return n


def _validate_ranking(ranking: Any, n: int) -> Ranking:
    if not isinstance(ranking, (list, tuple)):
        raise TallyError("a ranking must be a list or tuple of candidate indices")
    seen = 0
    out: list[int] = []
    for candidate in ranking:
        if isinstance(candidate, bool) or not isinstance(candidate, int):
            raise TallyError("a ranking may contain only integer candidate indices")
        if not 0 <= candidate < n:
            raise TallyError("a ranking names a candidate that does not exist")
        bit = 1 << candidate
        if seen & bit:
            raise TallyError("a ranking names the same candidate twice")
        seen |= bit
        out.append(int(candidate))
    return tuple(out)


def validate_ranking(ranking: Any, n: int) -> Ranking:
    """Check one ranking against ``n`` candidates and return it as a tuple.

    Accepts a list or tuple of distinct ``int`` indices in ``[0, n)``, possibly
    truncated, possibly empty.  Raises :class:`TallyError` for anything else
    (``bool`` is not an ``int`` here; strings and bytes are not rankings).
    """
    return _validate_ranking(ranking, check_candidate_count(n))


def normalise_rankings(rankings: Any, n: int) -> list[Ranking]:
    """Validate every ranking and return them as a list of tuples, in order."""
    check_candidate_count(n)
    if not isinstance(rankings, (list, tuple)):
        raise TallyError("rankings must be a list or tuple of rankings")
    if len(rankings) > MAX_BALLOTS:
        raise TallyError("too many ballots")
    return [_validate_ranking(ranking, n) for ranking in rankings]


def is_complete(ranking: Sequence[int], n: int) -> bool:
    """True if the (already validated) ranking mentions all ``n`` candidates."""
    return len(ranking) == n


def group_rankings(rankings: Sequence[Ranking]) -> list[tuple[Ranking, int]]:
    """Distinct rankings with how often each occurs, in sorted order.

    Counting works on this multiset, so no result can depend on the order in
    which ballots were supplied.
    """
    return sorted(Counter(rankings).items())
