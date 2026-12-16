"""Single-peaked preferences and the median voter (analysis, not a tally rule).

Put the candidates on a line (the *axis*), for example from left to right.  A
ranking is *single-peaked* on that axis when it has one favourite, the peak,
and gets steadily worse walking away from the peak in either direction.
Equivalently: for every ``k`` its top ``k`` candidates sit next to one another
on the axis.  A profile is single-peaked when every ranking in it is, on the
same axis.

The **median voter theorem**: sort the voters by where their peak lies on the
axis.  If the profile is single-peaked and the number of voters is odd, the
peak of the middle voter beats every other candidate head to head, so it is
the Condorcet winner.  This is why MediVote reports the Condorcet winner next
to the instant-runoff winner: instant runoff can eliminate exactly that
candidate (the "centre squeeze"), and then the two disagree.

These functions take complete rankings only (every ranking lists all ``n``
candidates) and raise :class:`TallyError` otherwise: a truncated ballot does
not say where its unranked candidates stand, so single-peakedness is not
defined for it here.
"""

from __future__ import annotations

from typing import Any, Sequence

from ..errors import TallyError
from .ballots import Ranking, check_candidate_count, normalise_rankings
from .ties import positions


def _complete_rankings(rankings: Any, n: int) -> list[Ranking]:
    out = normalise_rankings(rankings, n)
    if any(len(ranking) != n for ranking in out):
        raise TallyError("single-peaked analysis needs complete rankings")
    return out


def _validate_axis(axis: Any, n: int) -> tuple[int, ...]:
    if not isinstance(axis, (list, tuple)) or len(axis) != n:
        raise TallyError("an axis must list every candidate exactly once")
    for candidate in axis:
        if isinstance(candidate, bool) or not isinstance(candidate, int) or not 0 <= candidate < n:
            raise TallyError("an axis must list every candidate exactly once")
    if len(set(axis)) != n:
        raise TallyError("an axis must list every candidate exactly once")
    return tuple(int(candidate) for candidate in axis)


def _single_peaked(distinct: Sequence[Ranking], axis: Sequence[int]) -> bool:
    pos = positions(axis)
    for ranking in distinct:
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


def is_single_peaked(rankings: Sequence[Sequence[int]], n: int, axis: Sequence[int]) -> bool:
    """True if every ranking is single-peaked on ``axis`` (a left-to-right list of all candidates).

    An empty profile is single-peaked on every axis.
    """
    check_candidate_count(n)
    order = _validate_axis(axis, n)
    return _single_peaked(sorted(set(_complete_rankings(rankings, n))), order)


def find_single_peaked_axis(rankings: Sequence[Sequence[int]], n: int) -> tuple[int, ...] | None:
    """An axis on which the profile is single-peaked, or ``None`` if there is none.

    The answer depends only on which rankings occur, not on their order or
    multiplicity.  When several axes work (the mirror image always does) one
    of them is returned, always the same one for the same set of rankings.

    Method, polynomial in ``n`` and the number of distinct rankings.  Build
    the axis from both ends inwards.  A ranking is single-peaked on an axis
    exactly when, read from its worst candidate upwards, it takes candidates
    alternately off the two ends of the axis.  So follow every ranking from
    the bottom as far as the candidates placed so far allow; its next
    candidate must then become the innermost placed candidate on the left
    (if the ranking has used up everything placed on the left but not on the
    right), on the right (the reverse), or on either side (if it has used up
    both).  If it has used up neither, or two rankings demand different
    candidates in the same place, there is no axis.  Forced placements are
    made; when nothing is forced every ranking has used up everything placed,
    the rest of the problem is a fresh one that is its own mirror image, and
    the lowest-numbered candidate that some ranking wants at an end is put on
    the left without loss of generality.  The finished axis is checked with
    :func:`is_single_peaked` before it is returned.
    """
    check_candidate_count(n)
    distinct = sorted(set(_complete_rankings(rankings, n)))
    if not distinct:
        return tuple(range(n))
    worst_first = [tuple(reversed(ranking)) for ranking in distinct]
    voters = range(len(distinct))
    used = [0] * len(distinct)  # how far up each ranking has been followed
    used_left = [0] * len(distinct)
    used_right = [0] * len(distinct)
    left: list[int] = []  # placed candidates, outermost first
    right: list[int] = []
    placed = [False] * n
    while len(left) + len(right) < n:
        want_left: set[int] = set()
        want_right: set[int] = set()
        want_either: set[int] = set()
        for v in voters:
            order = worst_first[v]
            while True:
                candidate = order[used[v]]
                if used_left[v] < len(left) and left[used_left[v]] == candidate:
                    used_left[v] += 1
                elif used_right[v] < len(right) and right[used_right[v]] == candidate:
                    used_right[v] += 1
                else:
                    break
                used[v] += 1
            if placed[candidate]:
                return None  # a placed candidate that is not at an end of what this ranking has left
            done_left = used_left[v] == len(left)
            done_right = used_right[v] == len(right)
            if done_left and done_right:
                want_either.add(candidate)
            elif done_left:
                want_left.add(candidate)
            elif done_right:
                want_right.add(candidate)
            else:
                return None
        if len(want_left) > 1 or len(want_right) > 1:
            return None
        if n - len(left) - len(right) == 1:
            left.append(next(c for c in range(n) if not placed[c]))
            break
        if want_left & want_right:
            return None
        if want_left or want_right:
            for candidate in want_left:
                left.append(candidate)
                placed[candidate] = True
            for candidate in want_right:
                right.append(candidate)
                placed[candidate] = True
        else:
            if len(want_either) > 2:
                return None
            candidate = min(want_either)
            left.append(candidate)
            placed[candidate] = True
    axis = tuple(left) + tuple(reversed(right))
    return axis if _single_peaked(distinct, axis) else None


def median_peak(rankings: Sequence[Sequence[int]], axis: Sequence[int]) -> int | None:
    """The first choice of the median voter along ``axis``.

    Voters are sorted by the position of their first choice on the axis.  With
    an odd number of voters the result is the middle voter's first choice.
    With an even number it is the two middle voters' first choice if they
    share one, and ``None`` if they do not; ``None`` also for no voters.

    This only locates the median peak.  It is the Condorcet winner when the
    profile is single-peaked on ``axis`` and the number of voters is odd;
    check :func:`is_single_peaked` before relying on that.
    """
    if not isinstance(axis, (list, tuple)):
        raise TallyError("an axis must list every candidate exactly once")
    n = check_candidate_count(len(axis))
    order = _validate_axis(axis, n)
    pos = positions(order)
    peaks = sorted(pos[ranking[0]] for ranking in _complete_rankings(rankings, n))
    if not peaks:
        return None
    middle = len(peaks) // 2
    if len(peaks) % 2 == 1 or peaks[middle - 1] == peaks[middle]:
        return order[peaks[middle]]
    return None
