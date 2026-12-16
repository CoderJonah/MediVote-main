"""The one tie-breaking order every counting rule uses.

``tie_order(n, tie_seed)`` lists the candidates sorted by

    tagged_hash("medivote/tally/tie", tie_seed, index)

where ``index`` is the candidate index as 4 bytes, big endian (ties between
equal hashes, which would need a SHA-256 collision, fall back to the index).
It reads **from most favoured to least favoured**: wherever a rule meets an
exact tie that the ballots cannot resolve, the candidate that comes *earlier*
in this order gets the better outcome (wins, is ranked higher, survives an
elimination).  The hash of a candidate does not depend on ``n``, so adding a
candidate never reorders the others.

The seed is chosen by the caller.  For the order to be fair it must be fixed
by something no candidate or operator can steer after seeing the ballots;
choosing such a seed is the caller's job, not this module's.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Sequence

from ..codec import tagged_hash
from ..errors import TallyError
from .ballots import check_candidate_count

TIE_TAG = "medivote/tally/tie"
TIE_INDEX_BYTES = 4


def check_tie_seed(tie_seed: Any) -> bytes:
    if not isinstance(tie_seed, bytes):
        raise TallyError("the tie-break seed must be bytes")
    return tie_seed


def tie_order(n: int, tie_seed: bytes = b"") -> tuple[int, ...]:
    """Candidates ``0 .. n-1`` from most to least favoured in a tie."""
    check_candidate_count(n)
    check_tie_seed(tie_seed)
    keyed = sorted(
        (tagged_hash(TIE_TAG, tie_seed, index.to_bytes(TIE_INDEX_BYTES, "big")), index) for index in range(n)
    )
    return tuple(index for _, index in keyed)


def positions(order: Sequence[int]) -> list[int]:
    """``positions(order)[c]`` is where candidate ``c`` stands in ``order``."""
    pos = [0] * len(order)
    for place, candidate in enumerate(order):
        pos[candidate] = place
    return pos


@dataclass(frozen=True)
class RuleOutcome:
    """What one counting rule decided.

    ``winner`` is ``None`` and ``ranking`` is empty exactly when no ballot
    expresses any preference (no ballots, or only blank ones); otherwise
    ``ranking`` lists every candidate, winner first.  ``tie_broken`` says
    whether the tie-break order decided anything in ``winner``, ``ranking``
    or ``details``.
    """

    winner: int | None
    ranking: tuple[int, ...]
    tie_broken: bool
    details: dict[str, Any] = field(hash=False)


def rank_by_score(
    scores: Sequence[int], order: Sequence[int], *, highest_first: bool
) -> tuple[tuple[int, ...], bool, list[int]]:
    """Order candidates by score, equal scores by the tie-break order.

    Returns ``(ranking, tie_used, leaders)``: ``tie_used`` is True when two
    candidates share a score (so their relative place came from the tie-break
    order), and ``leaders`` are the candidates with the best score, by index.
    """
    pos = positions(order)
    sign = -1 if highest_first else 1
    ranking = tuple(sorted(range(len(scores)), key=lambda c: (sign * scores[c], pos[c])))
    best = scores[ranking[0]]
    leaders = [c for c in range(len(scores)) if scores[c] == best]
    return ranking, len(set(scores)) < len(scores), leaders


def linear_extension(beats: Sequence[Sequence[bool]], order: Sequence[int]) -> tuple[tuple[int, ...], bool]:
    """Turn a strict partial order into a full ranking.

    ``beats[i][j]`` must describe an acyclic relation.  Repeatedly take, among
    the candidates not yet placed, those that no other unplaced candidate
    beats, and place the one earliest in the tie-break order.  Returns
    ``(ranking, tie_used)`` where ``tie_used`` is True if at any step there
    was more than one such candidate, i.e. the relation alone did not fix the
    ranking.
    """
    n = len(beats)
    pos = positions(order)
    beaten_by = [sum(1 for i in range(n) if i != j and beats[i][j]) for j in range(n)]
    placed = [False] * n
    ranking: list[int] = []
    tie_used = False
    for _ in range(n):
        free = [c for c in range(n) if not placed[c] and beaten_by[c] == 0]
        if not free:
            raise TallyError("internal error: the relation to be ranked has a cycle")
        if len(free) > 1:
            tie_used = True
        chosen = min(free, key=lambda c: pos[c])
        placed[chosen] = True
        ranking.append(chosen)
        for j in range(n):
            if j != chosen and not placed[j] and beats[chosen][j]:
                beaten_by[j] -= 1
    return tuple(ranking), tie_used
