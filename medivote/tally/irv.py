"""Instant-runoff voting with a complete round-by-round record.

The count, exactly:

1. Every ballot counts for the highest-ranked candidate on it that has not
   been eliminated.  A ballot with no such candidate (blank from the start,
   or all its candidates eliminated) is *exhausted* and no longer counts.
2. A candidate with **strictly more than half of the continuing
   (non-exhausted) ballots** wins and the count stops.  So does a candidate
   who is the only one left.
3. Otherwise exactly one candidate is eliminated, the one with the fewest
   votes this round, and the next round starts at step 1.  There is no batch
   elimination: candidates with no votes are eliminated one per round too.

Ties for elimination are resolved in two steps.  First compare the tied
candidates' votes in the previous round and keep only those with the fewest
there, then the round before that, and so on back to round 1.  If more than
one candidate is still tied, the one that comes **last** in the tie-break
order (:func:`medivote.tally.ties.tie_order`) is eliminated, and the result
is marked ``tie_broken``.

The reported ``ranking`` is the winner, then the candidates still standing in
the last round by decreasing votes (ties by the same two steps: more votes in
earlier rounds first, then earlier in the tie-break order), then the
eliminated candidates, last eliminated first.

``tie_broken`` is True whenever the tie-break order decided an elimination
or a place in ``ranking``.  ``winner_tie_broken`` is narrower: it is True only
if the order decided an elimination between candidates who had votes.  When
it is False the winner is the same for every seed.  (A tie between candidates
with no votes at all cannot matter: nothing transfers when one of them goes,
so they all go, one per round, before anybody else, and the count carries on
from the same position whatever order they went in.)

If no ballot ranks anybody (no ballots, or only blank ones) there is no
winner and no ranking.

Which variant this is
---------------------
Rules called "instant runoff" or "ranked choice voting" differ in details
that can change the winner.  This one, against the common alternatives
(docs/TALLY_RULES.md has the worked examples):

* **One elimination per round.**  No batch elimination of several trailing
  candidates at once, and candidates without votes are not swept away
  together before round 1.  (Eliminating together only candidates who could
  not catch up even with each other's votes never changes the winner;
  eliminating all candidates tied for last place together can.)
* **Majority of continuing ballots.**  The winner needs more than half of
  the ballots that still count in that round, not of the ballots cast.  With
  truncated ballots the winner can therefore have fewer than half of all
  ballots.  There is no requirement to reach a majority of all ballots and
  no further round if nobody does.
* **The count stops at the first majority**, even with three or more
  candidates still standing.  Counting on to the last two never changes the
  winner; it would only change the reported final-round numbers.
* **Ties for elimination: earlier rounds, looking backwards, then the
  tie-break order.**  Not by lot (what statutes usually say), not by the
  first round forwards, not by eliminating all tied candidates.
* **Exhausted ballots simply stop counting.**  A ballot is never invalidated
  for what it leaves out; overvotes and skipped rankings do not exist here,
  because a ranking is a list of distinct candidates.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Sequence

from .ballots import Ranking, check_candidate_count, group_rankings, normalise_rankings
from .ties import positions, tie_order

TIE_NONE = "none"
TIE_EARLIER_ROUNDS = "earlier_rounds"
TIE_SEED = "seed"


@dataclass(frozen=True)
class IRVRound:
    """One round.  ``counts[c]`` is ``None`` once ``c`` has been eliminated."""

    number: int
    counts: tuple[int | None, ...]
    continuing: int  # ballots that counted for somebody this round
    exhausted: int  # ballots that did not (blank ballots included)
    threshold: int  # fewest votes that are strictly more than half of ``continuing``
    eliminated: int | None  # None in the last round
    tie_break: str  # how the elimination was decided: TIE_NONE, TIE_EARLIER_ROUNDS or TIE_SEED

    def to_obj(self) -> dict[str, Any]:
        return {
            "continuing": self.continuing,
            "counts": list(self.counts),
            "eliminated": self.eliminated,
            "exhausted": self.exhausted,
            "round": self.number,
            "threshold": self.threshold,
            "tie_break": self.tie_break,
        }


@dataclass(frozen=True)
class IRVResult:
    winner: int | None
    ranking: tuple[int, ...]
    rounds: tuple[IRVRound, ...]
    tie_broken: bool  # the tie-break order decided an elimination or a place in ``ranking``
    ranking_tie_break: str  # how ties among the last round's losers were ordered
    winner_tie_broken: bool  # the tie-break order decided an elimination between candidates with votes

    def to_obj(self) -> dict[str, Any]:
        return {
            "ranking": list(self.ranking),
            "ranking_tie_break": self.ranking_tie_break,
            "rounds": [r.to_obj() for r in self.rounds],
            "tie_broken": self.tie_broken,
            "winner": self.winner,
            "winner_tie_broken": self.winner_tie_broken,
        }


def count_irv(grouped: Sequence[tuple[Ranking, int]], n: int, order: Sequence[int]) -> IRVResult:
    """Run the count on validated, grouped rankings with a given tie-break order."""
    pos = positions(order)
    total = sum(weight for _, weight in grouped)
    active = [True] * n
    cursor = [0] * len(grouped)  # first entry of each ranking that might still be standing
    history: list[list[int]] = []
    rounds: list[IRVRound] = []
    eliminated: list[int] = []
    tie_broken = False
    winner_tie_broken = False
    while True:
        counts = [0] * n
        exhausted = 0
        for b, (ranking, weight) in enumerate(grouped):
            at = cursor[b]
            while at < len(ranking) and not active[ranking[at]]:
                at += 1
            cursor[b] = at
            if at == len(ranking):
                exhausted += weight
            else:
                counts[ranking[at]] += weight
        history.append(counts)
        continuing = total - exhausted
        standing = [c for c in range(n) if active[c]]
        shown = tuple(counts[c] if active[c] else None for c in range(n))
        threshold = continuing // 2 + 1
        number = len(rounds) + 1
        if continuing == 0:
            # Nobody is ranked by any ballot.  This can only be round 1: later
            # rounds always keep at least one ballot (see the tests).
            rounds.append(IRVRound(number, shown, continuing, exhausted, threshold, None, TIE_NONE))
            return IRVResult(None, (), tuple(rounds), False, TIE_NONE, False)
        top = max(counts[c] for c in standing)
        if 2 * top > continuing or len(standing) == 1:
            winner = next(c for c in standing if counts[c] == top)
            rounds.append(IRVRound(number, shown, continuing, exhausted, threshold, None, TIE_NONE))
            others = [c for c in standing if c != winner]
            past = {c: tuple(-earlier[c] for earlier in reversed(history)) for c in others}
            others.sort(key=lambda c: (past[c], pos[c]))
            ranking_tie = TIE_NONE
            if len({counts[c] for c in others}) < len(others):
                ranking_tie = TIE_EARLIER_ROUNDS
                if len(set(past.values())) < len(others):
                    ranking_tie = TIE_SEED
                    tie_broken = True
            ranking = (winner, *others, *reversed(eliminated))
            return IRVResult(winner, ranking, tuple(rounds), tie_broken, ranking_tie, winner_tie_broken)
        fewest = min(counts[c] for c in standing)
        tied = [c for c in standing if counts[c] == fewest]
        how = TIE_NONE
        if len(tied) > 1:
            how = TIE_EARLIER_ROUNDS
            for earlier in reversed(history[:-1]):
                fewest_then = min(earlier[c] for c in tied)
                tied = [c for c in tied if earlier[c] == fewest_then]
                if len(tied) == 1:
                    break
            if len(tied) > 1:
                how = TIE_SEED
                tie_broken = True
                if fewest > 0:
                    winner_tie_broken = True
        loser = max(tied, key=lambda c: pos[c])
        rounds.append(IRVRound(number, shown, continuing, exhausted, threshold, loser, how))
        active[loser] = False
        eliminated.append(loser)


def irv(
    rankings: Sequence[Sequence[int]], n: int, tie_seed: bytes = b"", *, allow_unseeded: bool = False
) -> IRVResult:
    """Instant-runoff count of ``rankings`` over ``n`` candidates (see the module docstring).

    Raises :class:`TallyError` for an empty ``tie_seed`` unless
    ``allow_unseeded=True`` is passed.
    """
    check_candidate_count(n)
    order = tie_order(n, tie_seed, allow_unseeded=allow_unseeded)
    return count_irv(group_rankings(normalise_rankings(rankings, n)), n, order)
