"""Independent review of ``medivote.tally``.

Three things live here.

1. **A second implementation of every rule**, written from the definitions and
   deliberately simple (functions named ``ref_*``).  It imports nothing from
   the package.  Where the package is clever the reference is brute force:
   instant runoff recounts every ballot every round, ranked pairs tries every
   order of locking equal victories, Schulze finds the strongest path by
   asking "can I get there using only victories of at least s votes?" for
   every s, the Smith set tries every subset.

2. **The comparison** on thousands of random small profiles (2 to 6
   candidates; complete, truncated and deliberately tied).  It is made at two
   levels, because two honest implementations can break exact ties
   differently:

   * *Any tie-break.*  The reference works out every candidate who could win
     under **some** way of resolving ties ("parallel universes").  If that is
     one candidate, the winner does not depend on tie-breaking at all and the
     package must name them, for every seed.  If it is several, the package's
     winner must be one of them, and an exact comparison of winners is
     impossible without agreeing on a tie-break: those profiles are counted as
     *excluded* from the exact comparison at this level (the counts are
     asserted below and reported in docs/TALLY_RULES.md).
   * *The documented tie-break.*  The reference applies the tie rules the
     package documents (seed order from ``hashlib``) and then winner, full
     ranking and flags must be identical on every profile, tied or not.

3. **The tie seed and determinism**: an empty seed is refused unless the
   caller opts in, and results do not depend on ballot order, candidate
   numbering or Python's hash randomisation.
"""

import hashlib
import json
import os
import random
import subprocess
import sys
from fractions import Fraction
from itertools import combinations, permutations

import pytest

from medivote.codec import canonical_bytes
from medivote.errors import TallyError
from medivote.tally import (
    RULES,
    borda,
    borda_from_rankings,
    borda_scores,
    borda_scores_from_pairwise,
    condorcet_winner,
    copeland,
    find_single_peaked_axis,
    group_rankings,
    irv,
    is_single_peaked,
    median_peak,
    minimax,
    pairwise_matrix,
    ranked_pairs,
    schulze,
    smith_set,
    strongest_paths,
    tally,
    tie_order,
    validate_pairwise,
)
from medivote.tally.borda import count_borda
from medivote.tally.condorcet import count_copeland, count_minimax, count_ranked_pairs, count_schulze
from medivote.tally.irv import count_irv
from medivote.tally.ties import check_tie_seed

from .test_tally_support import (
    TENNESSEE,
    TENNESSEE_PAIRWISE,
    random_single_peaked_profile,
    reference_tie_order,
)

MATRIX_RULES = ("ranked_pairs", "schulze", "minimax", "copeland", "borda")
SOME_SEEDS = (b"seed", b"\x00", b"review", b"\xff" * 32)


# =============================================================================
# 1. The reference implementation.  Nothing below imports medivote.tally.
# =============================================================================


def ref_pairwise(ballots, n):
    """m[i][j] = ballots that rank i and either rank j later or not at all."""
    m = [[0] * n for _ in range(n)]
    for ballot in ballots:
        for i in ballot:
            for j in range(n):
                if j != i and (j not in ballot or ballot.index(i) < ballot.index(j)):
                    m[i][j] += 1
    return m


def ref_weak_pairwise(ballots, names, unranked="below"):
    """Pairwise matrix of ballots that may contain equal ranks.

    ``ballots`` is a list of ``(count, ranks)`` where ``ranks`` is a list of
    strings, each string a group of candidates ranked equal: ``["AC", "B"]``
    is A = C > B.  Candidates a ballot does not mention are treated according
    to ``unranked``: ``"below"`` puts them, tied with one another, under every
    mentioned candidate (what this package does); ``"no_opinion"`` records no
    preference at all between a mentioned and an unmentioned candidate (what
    some published examples do).
    """
    n = len(names)
    m = [[0] * n for _ in range(n)]
    for count, ranks in ballots:
        level = {}
        for depth, group in enumerate(ranks):
            for name in group:
                assert name not in level
                level[name] = depth
        for i, a in enumerate(names):
            for j, b in enumerate(names):
                if a == b or a not in level:
                    continue
                if b in level:
                    if level[a] < level[b]:
                        m[i][j] += count
                elif unranked == "below":
                    m[i][j] += count
    return m


def ref_condorcet_winner(m):
    n = len(m)
    found = [i for i in range(n) if all(m[i][j] > m[j][i] for j in range(n) if j != i)]
    assert len(found) <= 1
    return found[0] if found else None


def ref_condorcet_loser(m):
    n = len(m)
    found = [i for i in range(n) if all(m[i][j] < m[j][i] for j in range(n) if j != i)]
    return found[0] if found else None


def ref_smith_set(m):
    """The smallest set whose every member beats every non-member: try all subsets, smallest first."""
    n = len(m)
    for size in range(1, n + 1):
        for members in combinations(range(n), size):
            if all(m[a][b] > m[b][a] for a in members for b in range(n) if b not in members):
                return members
    raise AssertionError("the set of all candidates always qualifies")


# -- instant runoff -------------------------------------------------------------


def ref_first_choices(ballots, n, out):
    """Recount from scratch: each ballot goes to its first candidate not in ``out``."""
    counts = {c: 0 for c in range(n) if c not in out}
    for ballot in ballots:
        for c in ballot:
            if c not in out:
                counts[c] += 1
                break
    return counts


def ref_irv_possible_winners(ballots, n):
    """Everyone who wins instant runoff under SOME resolution of last-place ties.

    Formulated differently from the package on purpose: no majority shortcut,
    just "drop a candidate with the fewest votes until one is left", branching
    whenever several candidates share last place.
    """
    if not any(ballots):
        return frozenset()
    memo = {}

    def explore(out):
        if out not in memo:
            counts = ref_first_choices(ballots, n, out)
            if len(counts) == 1:
                memo[out] = frozenset(counts)
            else:
                fewest = min(counts.values())
                found = frozenset()
                for c in counts:
                    if counts[c] == fewest:
                        found |= explore(out | {c})
                memo[out] = found
        return memo[out]

    return explore(frozenset())


def ref_irv(ballots, n, order):
    """The count as documented in medivote/tally/irv.py, written naively.

    Returns ``(winner, ranking, rounds, seed_used, seed_used_between_candidates_with_votes)``;
    ``rounds`` is a list of ``(counts, exhausted, eliminated)``.
    """
    place = {c: k for k, c in enumerate(order)}
    out = []
    rounds = []
    seed_used = seed_mattered = False
    while True:
        counts = ref_first_choices(ballots, n, out)
        continuing = sum(counts.values())
        exhausted = len(ballots) - continuing
        if continuing == 0:
            rounds.append((counts, exhausted, None))
            return None, (), rounds, False, False
        most = max(counts.values())
        if 2 * most > continuing or len(counts) == 1:
            (winner,) = [c for c in counts if counts[c] == most]
            rounds.append((counts, exhausted, None))
            break
        fewest = min(counts.values())
        tied = [c for c in counts if counts[c] == fewest]
        for earlier, _, _ in reversed(rounds):
            if len(tied) > 1:
                least_then = min(earlier[c] for c in tied)
                tied = [c for c in tied if earlier[c] == least_then]
        if len(tied) > 1:
            seed_used = True
            seed_mattered = seed_mattered or fewest > 0
        loser = max(tied, key=place.get)
        rounds.append((counts, exhausted, loser))
        out.append(loser)
    history = [r[0] for r in rounds]
    rest = [c for c in counts if c != winner]
    record = {c: [-earlier[c] for earlier in reversed(history)] for c in rest}
    rest.sort(key=lambda c: (record[c], place[c]))
    if len({tuple(record[c]) for c in rest}) < len(rest):
        seed_used = True
    return winner, (winner, *rest, *reversed(out)), rounds, seed_used, seed_mattered


# -- ranked pairs ---------------------------------------------------------------


def ref_reaches(edges, start, goal):
    """Is there a path of one or more ``edges`` from ``start`` to ``goal``?"""
    seen = set()
    todo = [start]
    while todo:
        here = todo.pop()
        for a, b in edges:
            if a == here and b not in seen:
                if b == goal:
                    return True
                seen.add(b)
                todo.append(b)
    return False


def ref_acyclic(edges):
    return not any(ref_reaches(edges, a, a) for a, _ in edges)


# Six candidates have 15 pairs, so one group of equal victories has at most
# 2**15 = 32768 partial states: with this limit nothing in this file is ever
# too big to try.
RP_STATE_LIMIT = 40000


def ref_lock_group(locked, group):
    """Every set of locked victories that SOME order of processing ``group`` can end in.

    Returns ``None`` if there are too many partial states to try.  The one
    shortcut: if everything still lockable can be locked together without a
    cycle, every order ends in the same place and there is nothing to try.
    """
    results = set()
    seen = set()
    todo = [frozenset(locked)]
    while todo:
        current = todo.pop()
        if current in seen:
            continue
        seen.add(current)
        if len(seen) > RP_STATE_LIMIT:
            return None
        lockable = [(w, l) for w, l in group if (w, l) not in current and not ref_reaches(current, l, w)]
        if not lockable:
            results.add(current)
        elif ref_acyclic(current | set(lockable)):
            results.add(current | frozenset(lockable))
        else:
            for pair in lockable:
                todo.append(current | {pair})
    return results


def ref_victory_groups(m, strength):
    """Victories grouped by decreasing strength; ``strength(m, w, l)`` measures one."""
    n = len(m)
    victories = [(w, l) for w in range(n) for l in range(n) if m[w][l] > m[l][w]]
    for value in sorted({strength(m, w, l) for w, l in victories}, reverse=True):
        yield [(w, l) for w, l in victories if strength(m, w, l) == value]


def winning_votes(m, w, l):
    return m[w][l]


def margin(m, w, l):
    return m[w][l] - m[l][w]


def votes_then_opposition(m, w, l):
    """Winning votes, and between victories with equal winning votes the one with the smaller losing side."""
    return (m[w][l], -m[l][w])


def ref_ranked_pairs_universes(m, strength=winning_votes):
    """Every final set of locked victories, over every way of ordering equal victories (or ``None``)."""
    states = {frozenset()}
    for group in ref_victory_groups(m, strength):
        after = set()
        for locked in states:
            ends = ref_lock_group(locked, group)
            if ends is None:
                return None
            after |= ends
            if len(after) > RP_STATE_LIMIT:
                return None
        states = after
    return states


def ref_sources(locked, n):
    """Candidates no locked victory points at."""
    return [c for c in range(n) if not any(l == c for _, l in locked)]


def ref_ranked_pairs_possible_winners(m, strength=winning_votes):
    universes = ref_ranked_pairs_universes(m, strength)
    if universes is None:
        return None
    if not any(any(row) for row in m):
        return frozenset()
    return frozenset(c for locked in universes for c in ref_sources(locked, len(m)))


def ref_extend(better, n, place):
    """Order candidates by a strict partial order, picking the earliest in ``place`` among the undominated."""
    ranking = []
    seed_used = False
    while len(ranking) < n:
        left = [c for c in range(n) if c not in ranking]
        top = [c for c in left if not any(better(o, c) for o in left)]
        seed_used = seed_used or len(top) > 1
        ranking.append(min(top, key=place.get))
    return tuple(ranking), seed_used


def ref_ranked_pairs(m, order, strength=winning_votes):
    """The documented procedure.  Returns ``(ranking, seed_used, locked victories)``."""
    n = len(m)
    place = {c: k for k, c in enumerate(order)}
    locked = set()
    seed_used = False
    for group in ref_victory_groups(m, strength):
        ends = ref_lock_group(locked, group)
        # ``None`` (too many states to list) still tells us what we need here:
        # the search only branches when the lockable victories cannot all be
        # locked together, and then there are at least two end states.  (End
        # states are the maximal sets that can be locked without a cycle; if
        # there were only one, M, some lockable victory e would be missing
        # from it, yet e alone can be locked and extends to a maximal set
        # that contains it, so is not M.)
        if ends is not None and len(ends) == 1:
            (only,) = ends
            locked = set(only)
        else:
            seed_used = True
            for w, l in sorted(group, key=lambda pair: (place[pair[0]], -place[pair[1]])):
                if not ref_reaches(locked, l, w):
                    locked.add((w, l))
    ranking, extension_seeded = ref_extend(lambda a, b: (a, b) in locked, n, place)
    return ranking, seed_used or extension_seeded, locked


# -- Schulze --------------------------------------------------------------------


def ref_strongest_paths(m, strength=winning_votes, nothing=0):
    """p[i][j] = the largest s such that j can be reached from i through victories of strength >= s.

    ``nothing`` is the value for "no path"; it must compare below every strength.
    """
    n = len(m)
    victories = {(w, l): strength(m, w, l) for w in range(n) for l in range(n) if m[w][l] > m[l][w]}
    p = [[nothing] * n for _ in range(n)]
    for s in sorted(set(victories.values())):
        strong_enough = [pair for pair, value in victories.items() if value >= s]
        for i in range(n):
            for j in range(n):
                if i != j and ref_reaches(strong_enough, i, j):
                    p[i][j] = s
    return p


def ref_schulze_potential_winners(m, strength=winning_votes, nothing=0):
    if not any(any(row) for row in m):
        return frozenset()
    p = ref_strongest_paths(m, strength, nothing)
    n = len(m)
    return frozenset(i for i in range(n) if all(p[i][j] >= p[j][i] for j in range(n)))


def ref_schulze(m, order, strength=winning_votes):
    p = ref_strongest_paths(m, strength)
    place = {c: k for k, c in enumerate(order)}
    return ref_extend(lambda a, b: p[a][b] > p[b][a], len(m), place)


# -- minimax, Copeland, Borda ---------------------------------------------------


def ref_minimax_scores(m, variant="winning_votes"):
    """Worst result of each candidate under the three published variants."""
    n = len(m)
    scores = []
    for i in range(n):
        others = [j for j in range(n) if j != i]
        if variant == "winning_votes":
            scores.append(max([m[j][i] for j in others if m[j][i] > m[i][j]], default=0))
        elif variant == "margins":
            scores.append(max(m[j][i] - m[i][j] for j in others))
        elif variant == "pairwise_opposition":
            scores.append(max(m[j][i] for j in others))
        else:
            raise AssertionError(variant)
    return scores


def ref_copeland_record(m):
    """(won, tied, lost) for each candidate."""
    n = len(m)
    record = []
    for i in range(n):
        won = sum(1 for j in range(n) if j != i and m[i][j] > m[j][i])
        lost = sum(1 for j in range(n) if j != i and m[i][j] < m[j][i])
        record.append((won, n - 1 - won - lost, lost))
    return record


def ref_copeland_scores(m, tie_value=None):
    """Wins minus losses, or with ``tie_value`` (a Fraction): wins plus ``tie_value`` per tie."""
    record = ref_copeland_record(m)
    if tie_value is None:
        return [won - lost for won, _, lost in record]
    return [won + tie_value * tied for won, tied, _ in record]


def ref_borda_scores(ballots, n, variant="unranked_zero"):
    """Borda scores under the conventions for truncated ballots named in docs/TALLY_RULES.md.

    * ``unranked_zero`` (this package): place k of a ballot scores n-1-k, an
      unranked candidate scores 0.
    * ``modified``: a ballot ranking r candidates gives r, r-1, ..., 1; unranked 0.
    * ``averaged``: unranked candidates share equally the points the ballot
      did not hand out (so every ballot gives n(n-1)/2 points in all).
    * ``one_based_unranked_one``: place k scores n-k, an unranked candidate 1.
    """
    scores = [Fraction(0)] * n
    for ballot in ballots:
        r = len(ballot)
        for k, c in enumerate(ballot):
            if variant in ("unranked_zero", "averaged"):
                scores[c] += n - 1 - k
            elif variant == "modified":
                scores[c] += r - k
            elif variant == "one_based_unranked_one":
                scores[c] += n - k
        missing = [c for c in range(n) if c not in ballot]
        for c in missing:
            if variant == "averaged":
                scores[c] += Fraction(len(missing) - 1, 2)  # the average of len(missing)-1, ..., 1, 0
            elif variant == "one_based_unranked_one":
                scores[c] += 1
    return scores


def ref_score_ranking(scores, order, highest_first):
    place = {c: k for k, c in enumerate(order)}
    sign = -1 if highest_first else 1
    ranking = tuple(sorted(range(len(scores)), key=lambda c: (sign * scores[c], place[c])))
    best = scores[ranking[0]]
    return ranking, [c for c in range(len(scores)) if scores[c] == best], len(set(scores)) < len(scores)


# =============================================================================
# 2. Profiles
# =============================================================================


def below(rng, k):
    """A number in ``0 .. k-1``.

    Built on ``rng.random()`` alone: that is the one sequence Python promises
    to keep the same for the same seed in every version, and the counts of
    tie-dependent profiles asserted below (and quoted in docs/TALLY_RULES.md)
    are only reproducible if the profiles are.
    """
    return int(rng.random() * k)


def shuffled(rng, n):
    order = list(range(n))
    for k in range(n - 1, 0, -1):
        pick = below(rng, k + 1)
        order[k], order[pick] = order[pick], order[k]
    return order


def profile(rng, n, kind):
    """A random profile of the given kind: 'complete', 'truncated' or 'tied'."""

    def ranking(truncate):
        ballot = shuffled(rng, n)
        return tuple(ballot[: below(rng, n + 1)]) if truncate else tuple(ballot)

    if kind == "complete":
        return [ranking(False) for _ in range(1 + below(rng, 31))]
    if kind == "truncated":
        return [ranking(True) for _ in range(1 + below(rng, 31))]
    # 'tied': few distinct ballots, repeated in equal blocks, often with their
    # mirror images or rotations, so that exact ties are the normal case.
    base = [ranking(rng.random() < 0.3) for _ in range(1 + below(rng, 3))]
    ballots = []
    block = 1 + below(rng, 3)
    for ballot in base:
        ballots += [ballot] * block
        shape = below(rng, 4)
        if shape == 0:
            ballots += [tuple(reversed(ballot))] * block
        elif shape == 1 and ballot:
            ballots += [ballot[k:] + ballot[:k] for k in range(1, len(ballot))] * block
        elif shape == 2:
            ballots += [ranking(False)] * block
    return ballots


KINDS = ("complete", "truncated", "tied")


def profiles(name, count, sizes=(2, 3, 4, 5, 6)):
    """``count`` profiles as ``(kind, n, ballots, seed)``: every kind with every size, equally often."""
    rng = random.Random(name)
    for trial in range(count):
        kind = KINDS[trial % len(KINDS)]
        n = sizes[(trial // len(KINDS)) % len(sizes)]
        yield kind, n, profile(rng, n, kind), SOME_SEEDS[trial % len(SOME_SEEDS)]


# =============================================================================
# 3. The comparison
# =============================================================================


def letters(text):
    """'ACB' -> (0, 2, 1)."""
    return tuple("ABCDEFGH".index(ch) for ch in text)


def expand(*groups):
    """``expand((3, "AB"), (2, "C"))`` -> three ballots A > B and two ballots C."""
    ballots = []
    for count, text in groups:
        ballots += [letters(text)] * count
    return ballots


DIRECT = {"ranked_pairs": ranked_pairs, "schulze": schulze, "minimax": minimax, "copeland": copeland, "borda": borda}


def same_winner_for_every_seed(rule, n, ballots, m, winner):
    """Does every seed in SOME_SEEDS give ``winner``?  (Through the rule's own function where it has one.)"""
    if rule in DIRECT:
        return all(DIRECT[rule](m, seed).winner == winner for seed in SOME_SEEDS)
    if rule == "irv":
        return all(irv(ballots, n, seed).winner == winner for seed in SOME_SEEDS)
    return all(tally(rule, n, rankings=ballots, tie_seed=seed).winner == winner for seed in SOME_SEEDS)


def compare(kind, n, ballots, seed, stats):
    """Check one profile at both levels; count in ``stats`` what the first level has to exclude."""
    what = (kind, n, ballots, seed)
    order = reference_tie_order(n, seed)
    assert tie_order(n, seed) == order
    m = ref_pairwise(ballots, n)
    as_tuples = tuple(map(tuple, m))
    stats[kind, "profiles"] += 1

    # -- things no tie-break can touch: always compared exactly ---------------
    assert pairwise_matrix(ballots, n) == m, what
    assert validate_pairwise(m, n, len(ballots)) == as_tuples, what  # a real matrix is never refused
    champion = ref_condorcet_winner(m)
    assert condorcet_winner(m) == champion, what
    assert smith_set(m) == ref_smith_set(m), what
    results = {rule: tally(rule, n, rankings=ballots, tie_seed=seed) for rule in RULES}
    nobody = not any(any(row) for row in m)
    for rule, result in results.items():
        assert result.pairwise == as_tuples and result.ballots == len(ballots), (rule, what)
        assert result.condorcet_winner == champion, (rule, what)
        if nobody:
            assert (result.winner, result.ranking, result.tie_broken) == (None, (), False), (rule, what)
            assert result.details["winner_tie_broken"] is False, (rule, what)
        else:
            assert sorted(result.ranking) == list(range(n)) and result.ranking[0] == result.winner, (rule, what)
        if rule in MATRIX_RULES:
            from_matrix = tally(rule, n, pairwise=m, tie_seed=seed)
            assert (from_matrix.winner, from_matrix.ranking, from_matrix.tie_broken) == (
                result.winner,
                result.ranking,
                result.tie_broken,
            ), (rule, what)
            assert from_matrix.details == {k: v for k, v in result.details.items() if k != "irv"}, (rule, what)
    if nobody:
        stats[kind, "no_preferences"] += 1
        assert ref_irv_possible_winners(ballots, n) == frozenset()
        return

    # -- instant runoff -------------------------------------------------------
    result = results["irv"]
    winner, ranking, rounds, seed_used, seed_mattered = ref_irv(ballots, n, order)
    assert (result.winner, result.ranking, result.tie_broken, result.details["winner_tie_broken"]) == (
        winner,
        ranking,
        seed_used,
        seed_mattered,
    ), what
    assert [(r["counts"], r["exhausted"], r["eliminated"]) for r in result.details["irv"]["rounds"]] == [
        ([counts.get(c) for c in range(n)], exhausted, loser) for counts, exhausted, loser in rounds
    ], what
    irv_possible = ref_irv_possible_winners(ballots, n)
    assert result.winner in irv_possible, what
    assert result.winner != ref_condorcet_loser(m), what  # instant runoff never elects a Condorcet loser
    if len(irv_possible) == 1:
        assert same_winner_for_every_seed("irv", n, ballots, m, winner), what
    else:
        stats[kind, "irv"] += 1

    # -- Condorcet winner, else instant runoff ---------------------------------
    result = results["condorcet_irv"]
    if champion is None:
        assert (result.winner, result.ranking, result.details["method"]) == (winner, ranking, "irv"), what
        if len(irv_possible) == 1:
            assert same_winner_for_every_seed("condorcet_irv", n, ballots, m, winner), what
        else:
            stats[kind, "condorcet_irv"] += 1
    else:
        behind = tuple(c for c in ranking if c != champion)
        expected = (champion, (champion, *behind), "condorcet")
        assert (result.winner, result.ranking, result.details["method"]) == expected, what
        assert result.details["winner_tie_broken"] is False, what
        assert same_winner_for_every_seed("condorcet_irv", n, ballots, m, champion), what
    assert result.tie_broken == seed_used, what
    if result.winner not in ref_smith_set(m):
        # Possible, because the fallback is plain instant runoff over all the
        # candidates; but only with five or more candidates unless some pair
        # of candidates ties exactly (see docs/TALLY_RULES.md).
        stats[kind, "condorcet_irv_outside_smith_set"] += 1
        assert n >= 5 or any(m[i][j] == m[j][i] for i in range(n) for j in range(i)), what

    # -- ranked pairs ---------------------------------------------------------
    result = results["ranked_pairs"]
    ranking, seed_used, locked = ref_ranked_pairs(m, order)
    assert (result.ranking, result.tie_broken) == (ranking, seed_used), what
    assert {(p["winner"], p["loser"]) for p in result.details["pairs"] if p["locked"]} == locked, what
    assert all((p["votes"], p["against"]) == (m[p["winner"]][p["loser"]], m[p["loser"]][p["winner"]])
               for p in result.details["pairs"]), what
    possible = ref_ranked_pairs_possible_winners(m)
    if possible is None:
        stats[kind, "ranked_pairs_not_enumerated"] += 1
    else:
        assert result.winner in possible, what
        if len(possible) == 1:
            assert same_winner_for_every_seed("ranked_pairs", n, ballots, m, result.winner), what
        else:
            stats[kind, "ranked_pairs"] += 1
            assert result.details["winner_tie_broken"] is True, what

    # -- Schulze --------------------------------------------------------------
    result = results["schulze"]
    assert strongest_paths(m) == ref_strongest_paths(m) == result.details["strengths"], what
    possible = ref_schulze_potential_winners(m)
    assert (result.ranking, result.tie_broken) == ref_schulze(m, order), what
    assert result.details["potential_winners"] == sorted(possible) and result.winner in possible, what
    assert result.details["winner_tie_broken"] == (len(possible) > 1), what
    if len(possible) == 1:
        assert same_winner_for_every_seed("schulze", n, ballots, m, result.winner), what
    else:
        stats[kind, "schulze"] += 1

    # -- minimax, Copeland, Borda: a score each, best score wins ---------------
    record = ref_copeland_record(m)
    assert results["copeland"].details["wins"] == [won for won, _, _ in record], what
    assert results["copeland"].details["ties"] == [tied for _, tied, _ in record], what
    assert results["copeland"].details["losses"] == [lost for _, _, lost in record], what
    borda_reference = [int(score) for score in ref_borda_scores(ballots, n)]
    assert borda_scores(ballots, n) == borda_scores_from_pairwise(m) == borda_reference, what
    for rule, scores, highest_first in (
        ("minimax", ref_minimax_scores(m), False),
        ("copeland", ref_copeland_scores(m), True),
        ("borda", borda_reference, True),
    ):
        result = results[rule]
        ranking, leaders, tied = ref_score_ranking(scores, order, highest_first)
        assert (result.ranking, result.tie_broken, result.details["scores"], result.details["leaders"]) == (
            ranking,
            tied,
            scores,
            leaders,
        ), (rule, what)
        assert result.details["winner_tie_broken"] == (len(leaders) > 1), (rule, what)
        if len(leaders) == 1:
            assert same_winner_for_every_seed(rule, n, ballots, m, leaders[0]), (rule, what)
        else:
            stats[kind, rule] += 1
    # Ranked pairs, Schulze and Copeland stay inside the Smith set whatever the
    # ties; minimax and Borda need not.
    smith = ref_smith_set(m)
    for rule in ("ranked_pairs", "schulze", "copeland"):
        assert results[rule].winner in smith, (rule, what)
    for rule in ("minimax", "borda"):
        if not set(results[rule].details["leaders"]) <= set(smith):
            stats[kind, rule + "_outside_smith_set"] += 1
    # A candidate who loses to every other is never elected by these five
    # (minimax can elect one, and so can Borda when ballots are truncated).
    for rule in ("condorcet_irv", "irv", "ranked_pairs", "schulze", "copeland"):
        assert results[rule].winner != ref_condorcet_loser(m), (rule, what)
    if all(len(ballot) == n for ballot in ballots):
        assert ref_condorcet_loser(m) not in results["borda"].details["leaders"], what
    if champion is not None:
        # every rule but instant runoff and Borda must elect a Condorcet winner
        for rule in ("condorcet_irv", "ranked_pairs", "schulze", "minimax", "copeland"):
            assert results[rule].winner == champion, (rule, what)
            assert results[rule].details["winner_tie_broken"] is False, (rule, what)


def run_comparison(name, count):
    stats = {}
    counter = _Counter(stats)
    for kind, n, ballots, seed in profiles(name, count):
        compare(kind, n, ballots, seed, counter)
    return stats


class _Counter:
    """``counter[kind, key] += 1`` builds ``{key: {kind: count}}``."""

    def __init__(self, stats):
        self.stats = stats

    def __getitem__(self, where):
        kind, key = where
        return self.stats.get(key, {}).get(kind, 0)

    def __setitem__(self, where, value):
        kind, key = where
        self.stats.setdefault(key, {})[kind] = value


# What the first level ("any tie-break") had to leave out of the exact
# comparison of winners, by rule and kind of profile: the profiles on which the
# reference finds more than one possible winner, so that the winner
# legitimately depends on how exact ties are resolved.  Nothing else is
# excluded, and at the second level (the documented tie-break) nothing is
# excluded at all.  docs/TALLY_RULES.md quotes these numbers.
TIE_DEPENDENT_1500 = {
    "profiles": {"complete": 500, "truncated": 500, "tied": 500},
    "no_preferences": {"truncated": 2, "tied": 9},
    "irv": {"complete": 125, "truncated": 127, "tied": 304},
    "condorcet_irv": {"complete": 100, "truncated": 111, "tied": 283},
    "ranked_pairs": {"complete": 94, "truncated": 92, "tied": 259},
    "schulze": {"complete": 94, "truncated": 87, "tied": 260},
    "minimax": {"complete": 94, "truncated": 86, "tied": 260},
    "copeland": {"complete": 79, "truncated": 87, "tied": 207},
    "borda": {"complete": 53, "truncated": 48, "tied": 192},
}


def outside_the_smith_set(stats):
    """Take the counts of winners outside the Smith set (observations, not exclusions) out of ``stats``."""
    return {
        key[: -len("_outside_smith_set")]: sum(stats.pop(key).values())
        for key in sorted(stats)
        if key.endswith("_outside_smith_set")
    }


def test_package_agrees_with_the_reference_on_random_profiles():
    stats = run_comparison("review", 1500)
    outside = outside_the_smith_set(stats)
    assert stats == TIE_DEPENDENT_1500
    assert "ranked_pairs_not_enumerated" not in stats
    # compare() insists that ranked pairs, Schulze and Copeland never leave the
    # Smith set; minimax and Borda did (a candidate outside it had the best score).
    assert outside == {"borda": 54, "minimax": 7}


TIE_DEPENDENT_6000 = {
    "irv": 2343,
    "condorcet_irv": 2093,
    "ranked_pairs": 1920,
    "schulze": 1906,
    "minimax": 1909,
    "copeland": 1480,
    "borda": 1243,
    "no_preferences": 57,
}


@pytest.mark.slow
def test_package_agrees_with_the_reference_on_many_more_random_profiles():
    stats = run_comparison("review, slow", 6000)
    outside = outside_the_smith_set(stats)
    assert stats.pop("profiles") == {"complete": 2000, "truncated": 2000, "tied": 2000}
    assert "ranked_pairs_not_enumerated" not in stats
    # Every rule met both situations often: a winner no tie-break can change
    # (compared exactly) and a winner that depends on the tie-break (checked
    # to be one of the possible winners).
    assert {key: sum(by_kind.values()) for key, by_kind in stats.items()} == TIE_DEPENDENT_6000
    assert outside == {"borda": 270, "condorcet_irv": 2, "minimax": 14}


# =============================================================================
# 4. The flags, against every possible tie-break order
# =============================================================================
#
# A seed can only produce some of the n! orders, so "the same for every seed"
# is tested here in its strongest form: the same for every order.


def outcomes_for_every_order(ballots, n):
    """``{rule: [(order, outcome), ...]}`` over all n! tie-break orders, via the package's counting functions."""
    m = pairwise_matrix(ballots, n)
    grouped = group_rankings([tuple(ballot) for ballot in ballots])
    found = {rule: [] for rule in ("irv", *MATRIX_RULES)}
    for order in permutations(range(n)):
        found["irv"].append((order, count_irv(grouped, n, order)))
        found["ranked_pairs"].append((order, count_ranked_pairs(m, order)))
        found["schulze"].append((order, count_schulze(m, order)))
        found["minimax"].append((order, count_minimax(m, order)))
        found["copeland"].append((order, count_copeland(m, order)))
        found["borda"].append((order, count_borda(borda_scores(ballots, n), order)))
    return found


def winner_flag(outcome):
    return outcome.winner_tie_broken if hasattr(outcome, "winner_tie_broken") else outcome.details["winner_tie_broken"]


def test_flags_hold_for_every_possible_tie_break_order():
    seen = {rule: [0, 0] for rule in ("irv", *MATRIX_RULES)}  # [flag raised, flag raised and the winner did vary]
    for kind, n, ballots, _ in profiles("every order", 450, sizes=(2, 3, 4)):
        m = ref_pairwise(ballots, n)
        if not any(any(row) for row in m):
            continue
        what = (kind, n, ballots)
        exact = {
            "irv": ref_irv_possible_winners(ballots, n),
            "ranked_pairs": ref_ranked_pairs_possible_winners(m),
            "schulze": ref_schulze_potential_winners(m),
            "minimax": frozenset(ref_score_ranking(ref_minimax_scores(m), range(n), False)[1]),
            "copeland": frozenset(ref_score_ranking(ref_copeland_scores(m), range(n), True)[1]),
            "borda": frozenset(ref_score_ranking(ref_borda_scores(ballots, n), range(n), True)[1]),
        }
        for rule, outcomes in outcomes_for_every_order(ballots, n).items():
            winners = {outcome.winner for _, outcome in outcomes}
            rankings = {outcome.ranking for _, outcome in outcomes}
            # tie_broken False for one order: winner and ranking are the same for all of them.
            if not all(outcome.tie_broken for _, outcome in outcomes):
                assert len(rankings) == 1 and not any(outcome.tie_broken for _, outcome in outcomes), (rule, what)
            # winner_tie_broken False for one order: the winner is the same for all of them.
            if not all(winner_flag(outcome) for _, outcome in outcomes):
                assert len(winners) == 1, (rule, what)
            else:
                seen[rule][0] += 1
                seen[rule][1] += len(winners) > 1
            # Whatever the order, the winner is one the reference calls possible ...
            assert winners <= exact[rule], (rule, what)
            if rule in ("schulze", "minimax", "copeland", "borda"):
                # ... and for these four every possible winner does win for some order, and the flag is exact.
                assert winners == exact[rule], (rule, what)
                assert all(winner_flag(outcome) == (len(winners) > 1) for _, outcome in outcomes), (rule, what)
    # The flag is exact for four rules; for instant runoff and ranked pairs it
    # may be raised although every order elects the same candidate (it "errs
    # on the side of True", as documented), and this run met both situations.
    for rule in ("schulze", "minimax", "copeland", "borda"):
        assert seen[rule][0] == seen[rule][1] > 0
    for rule in ("irv", "ranked_pairs"):
        assert 0 < seen[rule][1] <= seen[rule][0]
    assert seen["irv"][1] < seen["irv"][0]


# =============================================================================
# 5. Which variant of each rule this is: where the alternatives part company
# =============================================================================
#
# The small profiles below were found by searching with the reference
# functions above; each number in a comment is asserted.  They are the worked
# examples of docs/TALLY_RULES.md.

A, B, C, D, E = range(5)


def sole(candidates):
    (only,) = candidates
    return only


def highest(scores):
    return [c for c in range(len(scores)) if scores[c] == max(scores)]


def test_with_complete_ballots_winning_votes_margins_and_opposition_all_agree():
    compared = 0
    for kind, n, ballots, seed in profiles("complete ballots", 360, sizes=(2, 3, 4, 5)):
        if any(len(ballot) != n for ballot in ballots):
            continue
        compared += 1
        order = reference_tie_order(n, seed)
        m = ref_pairwise(ballots, n)
        assert all(m[i][j] + m[j][i] == len(ballots) for i in range(n) for j in range(n) if i != j)
        # ranked pairs and Schulze: the same ranking whether victories are measured by votes or by margin
        assert ranked_pairs(m, seed).ranking == ref_ranked_pairs(m, order, margin)[0], (ballots, n)
        assert ref_ranked_pairs_possible_winners(m, margin) == ref_ranked_pairs_possible_winners(m), (ballots, n)
        assert schulze(m, seed).ranking == ref_schulze(m, order, margin)[0], (ballots, n)
        # minimax: the three published variants rank the candidates identically
        expected = minimax(m, seed).ranking
        for variant in ("winning_votes", "margins", "pairwise_opposition"):
            scores = ref_minimax_scores(m, variant)
            assert ref_score_ranking(scores, order, False)[0] == expected, (variant, ballots, n)
    assert compared > 120


# 9 ballots, 3 candidates:  3 B,  2 A>C>B,  2 C>B,  1 A>C,  1 B>A>C.
#   B beats A 6-3, C beats B 5-4, A beats C 4-2: a cycle.
#   By winning votes the victories rank 6, 5, 4: A>C is the weakest and gives way, C wins.
#   By margin they rank 3 (B>A), 2 (A>C), 1 (C>B): C>B is the weakest and gives way, B wins.
VOTES_OR_MARGINS = expand((3, "B"), (2, "ACB"), (2, "CB"), (1, "AC"), (1, "BAC"))


def test_with_truncated_ballots_winning_votes_and_margins_can_disagree():
    m = ref_pairwise(VOTES_OR_MARGINS, 3)
    assert m == [[0, 3, 4], [6, 0, 4], [2, 5, 0]]
    for seed in SOME_SEEDS:  # this package: winning votes, and no tie anywhere
        for rule in (ranked_pairs, schulze, minimax):
            outcome = rule(m, seed)
            assert (outcome.winner, outcome.tie_broken) == (C, False)
    assert ref_ranked_pairs_possible_winners(m, winning_votes) == {C}
    assert ref_ranked_pairs_possible_winners(m, margin) == {B}
    assert ref_schulze_potential_winners(m, winning_votes) == {C}
    assert ref_schulze_potential_winners(m, margin) == {B}
    assert ref_minimax_scores(m, "winning_votes") == [6, 5, 4]
    assert ref_minimax_scores(m, "margins") == [3, 1, 2]


# 21 ballots, 3 candidates:  9 A,  6 B>C>A,  5 C,  1 B>A>C.
#   A beats B 9-7, B beats C 7-5, C beats A 11-10.
#   worst defeat by winning votes:        A 11, B 9, C 7   -> C
#   worst defeat by margin:               A 1,  B 2, C 2   -> A
#   largest vote against (any opponent):  A 11, B 9, C 10  -> B
MINIMAX_THREE_WAYS = expand((9, "A"), (6, "BCA"), (5, "C"), (1, "BAC"))


def test_the_three_minimax_variants_can_elect_three_different_candidates():
    m = ref_pairwise(MINIMAX_THREE_WAYS, 3)
    assert m == [[0, 9, 10], [7, 0, 7], [11, 5, 0]]
    assert ref_minimax_scores(m, "winning_votes") == [11, 9, 7]
    assert ref_minimax_scores(m, "margins") == [1, 2, 2]
    assert ref_minimax_scores(m, "pairwise_opposition") == [11, 9, 10]
    outcome = minimax(m, b"seed")
    assert (outcome.winner, outcome.details["scores"], outcome.details["strength"]) == (C, [11, 9, 7], "winning_votes")
    assert outcome.details["winner_tie_broken"] is False


# 7 ballots, 3 candidates:  3 A>B,  2 B>C>A,  1 C>A>B,  1 C.
#   B beats C 5-2, A beats B 4-2, C beats A 4-3: a cycle whose two weakest
#   victories both have 4 winning votes.  This package treats them as equal
#   and lets the tie-break order decide between A and B.  Schulze's own
#   definition, and "smaller losing side first" as in MAM, would call A>B
#   (4-2) the stronger of the two and elect A without a tie-break; so would
#   margins.
EQUAL_WINNING_VOTES = expand((3, "AB"), (2, "BCA"), (1, "CAB"), (1, "C"))


def test_equal_winning_votes_are_a_tie_here_whatever_the_losing_side():
    m = ref_pairwise(EQUAL_WINNING_VOTES, 3)
    assert m == [[0, 4, 3], [2, 0, 5], [4, 2, 0]]
    assert ref_ranked_pairs_possible_winners(m, winning_votes) == {A, B}
    assert ref_schulze_potential_winners(m, winning_votes) == {A, B}
    assert ref_ranked_pairs_possible_winners(m, votes_then_opposition) == {A}
    assert ref_schulze_potential_winners(m, votes_then_opposition, (0, 0)) == {A}
    assert ref_ranked_pairs_possible_winners(m, margin) == ref_schulze_potential_winners(m, margin) == {A}
    winners = {rule.__name__: set() for rule in (ranked_pairs, schulze, minimax)}
    for seed in [bytes([k]) for k in range(1, 40)]:
        place = reference_tie_order(3, seed).index
        for rule in (ranked_pairs, schulze, minimax):
            outcome = rule(m, seed)
            assert outcome.details["winner_tie_broken"] is True and outcome.tie_broken is True
            if rule is ranked_pairs:
                # The tied victories are A>B and C>A; the one whose winner the
                # seed favours is locked first.  A>B first: A wins.  C>A first:
                # A>B can no longer be locked and B, who beats C, wins.
                assert outcome.winner == (A if place(A) < place(C) else B)
            else:
                assert outcome.winner == min((A, B), key=place)  # whoever of A and B the seed favours
            winners[rule.__name__].add(outcome.winner)
    assert winners == {"ranked_pairs": {A, B}, "schulze": {A, B}, "minimax": {A, B}}


def test_the_finer_ordering_only_ever_settles_what_this_package_leaves_to_the_seed():
    # If plain winning votes give one possible winner, ordering equal
    # victories by the smaller losing side gives the same one: it can remove
    # possible winners, never add or replace one.
    narrowed = 0
    for kind, n, ballots, _ in profiles("finer ordering", 600, sizes=(3, 4, 5)):
        m = ref_pairwise(ballots, n)
        plain = ref_schulze_potential_winners(m)
        finer = ref_schulze_potential_winners(m, votes_then_opposition, (0, 0))
        assert finer <= plain, (ballots, n)
        narrowed += finer < plain
        plain = ref_ranked_pairs_possible_winners(m)
        finer = ref_ranked_pairs_possible_winners(m, votes_then_opposition)
        assert finer <= plain, (ballots, n)
        narrowed += finer < plain
        if all(len(ballot) == n for ballot in ballots):
            assert finer == plain  # complete ballots: equal winning votes means equal losing votes
    assert narrowed > 0


def test_copeland_wins_minus_losses_orders_exactly_like_wins_plus_half_ties():
    half = Fraction(1, 2)
    for kind, n, ballots, seed in profiles("copeland", 500):
        order = reference_tie_order(n, seed)
        m = ref_pairwise(ballots, n)
        ours = ref_score_ranking(ref_copeland_scores(m), order, True)
        theirs = ref_score_ranking(ref_copeland_scores(m, half), order, True)
        assert ours == theirs, (ballots, n)
        # in fact: wins + ties/2 == (n - 1 + wins - losses) / 2
        assert ref_copeland_scores(m, half) == [Fraction(n - 1 + score, 2) for score in ref_copeland_scores(m)]
        if any(any(row) for row in m):
            assert copeland(m, seed).ranking == theirs[0]


# 4 ballots, 5 candidates:  2 D>A>B>C>E,  1 B>C>E>D>A,  1 A>B>E>C>D.
#   won-tied-lost:  A 3-0-1,  B 2-1-1,  C 1-1-2,  D 1-3-0,  E 0-1-3.
#   wins minus losses (here), or a half point per tie:  A 2, B 1, D 1  -> A
#   a full point per tie ("fewest defeats"):            D 4, A 3, B 3  -> D, the only unbeaten candidate
COPELAND_TIES = expand((2, "DABCE"), (1, "BCEDA"), (1, "ABECD"))


def test_copeland_counting_a_tie_as_a_win_is_a_different_rule():
    m = ref_pairwise(COPELAND_TIES, 5)
    assert ref_copeland_record(m) == [(3, 0, 1), (2, 1, 1), (1, 1, 2), (1, 3, 0), (0, 1, 3)]
    assert ref_copeland_scores(m) == [2, 1, -1, 1, -3]
    assert highest(ref_copeland_scores(m, Fraction(1, 2))) == [A]
    assert highest(ref_copeland_scores(m, Fraction(0))) == [A]
    assert highest(ref_copeland_scores(m, Fraction(1))) == [D]
    outcome = copeland(m, b"seed")
    assert (outcome.winner, outcome.details["scores"]) == (A, [2, 1, -1, 1, -3])
    assert outcome.details["winner_tie_broken"] is False


# 13 ballots, 4 candidates:  5 A,  4 B>D>A,  3 D,  1 C>B>D.
#   this package (ranked as if complete, unranked 0):    A 19, B 14, C 3,  D 18  -> A
#   modified Borda (a ballot of r names gives r..1):     A 9,  B 14, C 3,  D 12  -> B
#   unranked share the points not handed out:            A 22, B 22, C 11, D 23  -> D
BORDA_THREE_WAYS = expand((5, "A"), (4, "BDA"), (3, "D"), (1, "CBD"))

# 8 ballots, 3 candidates:  5 C>A,  3 A.  C is the first choice of a majority.
#   this package:  A 11, B 0, C 10  -> A   (the three A voters, by naming nobody else, give C nothing)
#   modified:      A 8,  B 0, C 10  -> C
#   shared:        A 11, B 1.5, C 11.5 -> C
BORDA_BULLET = expand((5, "CA"), (3, "A"))


def test_the_borda_conventions_for_truncated_ballots_can_elect_different_candidates():
    assert ref_borda_scores(BORDA_THREE_WAYS, 4, "unranked_zero") == [19, 14, 3, 18]
    assert ref_borda_scores(BORDA_THREE_WAYS, 4, "modified") == [9, 14, 3, 12]
    assert ref_borda_scores(BORDA_THREE_WAYS, 4, "averaged") == [22, 22, 11, 23]
    assert ref_borda_scores(BORDA_THREE_WAYS, 4, "one_based_unranked_one") == [19 + 13, 14 + 13, 3 + 13, 18 + 13]
    for outcome in (
        borda_from_rankings(BORDA_THREE_WAYS, 4, b"seed"),
        borda(pairwise_matrix(BORDA_THREE_WAYS, 4), b"seed"),
    ):
        assert (outcome.winner, outcome.details["scores"], outcome.tie_broken) == (A, [19, 14, 3, 18], False)

    assert ref_borda_scores(BORDA_BULLET, 3, "unranked_zero") == [11, 0, 10]
    assert ref_borda_scores(BORDA_BULLET, 3, "modified") == [8, 0, 10]
    assert ref_borda_scores(BORDA_BULLET, 3, "averaged") == [11, Fraction(3, 2), Fraction(23, 2)]
    assert tally("borda", 3, rankings=BORDA_BULLET, tie_seed=b"seed").winner == A
    for rule in ("condorcet_irv", "irv", "ranked_pairs", "schulze", "minimax", "copeland"):
        assert tally(rule, 3, rankings=BORDA_BULLET, tie_seed=b"seed").winner == C


# 11 ballots, 3 candidates:  5 C,  3 A>B>C,  3 B>A>C.
#   C loses to A 5-6 and to B 5-6: the Condorcet loser.  But the five ballots
#   that name only C give A and B nothing, and C wins: C 10, A 9, B 9.
#   Had those five voters gone on to rank A and B in any order, C could not
#   have won; nor can C win here under the averaging convention.
BORDA_CONDORCET_LOSER = expand((5, "C"), (3, "ABC"), (3, "BAC"))


def test_borda_with_bullet_votes_can_elect_the_condorcet_loser():
    m = ref_pairwise(BORDA_CONDORCET_LOSER, 3)
    assert m == [[0, 3, 6], [3, 0, 6], [5, 5, 0]]
    assert ref_condorcet_loser(m) == C
    outcome = borda(m, b"seed")
    assert (outcome.winner, outcome.details["scores"], outcome.tie_broken) == (C, [9, 9, 10], True)
    assert outcome.details["winner_tie_broken"] is False  # the tie is between A and B, behind the winner
    assert ref_borda_scores(BORDA_CONDORCET_LOSER, 3, "modified") == [15, 15, 11]
    assert ref_borda_scores(BORDA_CONDORCET_LOSER, 3, "averaged") == [Fraction(23, 2), Fraction(23, 2), 10]
    # The modified count is not immune either:  6 B,  6 C,  3 A>C,  2 A>B.
    # A loses to B 5-6 and to C 5-6, and has the most modified-Borda points: A 10, B 8, C 9.
    other = expand((6, "B"), (6, "C"), (3, "AC"), (2, "AB"))
    assert ref_condorcet_loser(ref_pairwise(other, 3)) == A
    assert ref_borda_scores(other, 3, "modified") == [10, 8, 9]
    # Averaging is: a candidate's averaged score is (n-1)V/2 plus half the sum
    # of their pairwise margins, so a Condorcet loser is below the average
    # score.  Checked on random truncated profiles; it also covers complete
    # ballots, where the conventions coincide.
    losers = 0
    for kind, n, ballots, _ in profiles("borda loser", 900, sizes=(3, 4, 5)):
        m = ref_pairwise(ballots, n)
        scores = ref_borda_scores(ballots, n, "averaged")
        half = Fraction(1, 2)
        assert scores == [
            half * (n - 1) * len(ballots) + half * sum(m[i][j] - m[j][i] for j in range(n)) for i in range(n)
        ]
        loser = ref_condorcet_loser(m)
        if loser is not None:
            losers += 1
            assert scores[loser] < max(scores), (ballots, n)
    assert losers > 100


# 10 ballots, 3 candidates:  4 A,  3 B>C,  3 C>B.
#   B and C tie for last place with 3 each.  One of them is eliminated (the
#   seed says which), the other inherits those votes and beats A 6-4.
#   Eliminating both tied candidates at once would elect A instead.
IRV_TIED_FOR_LAST = expand((4, "A"), (3, "BC"), (3, "CB"))


def test_irv_eliminates_one_candidate_at_a_time_even_when_several_tie_for_last():
    winners = set()
    for seed in [bytes([k]) for k in range(1, 30)]:
        result = irv(IRV_TIED_FOR_LAST, 3, seed)
        assert [r.counts for r in result.rounds][0] == (4, 3, 3)
        assert result.rounds[0].tie_break == "seed" and result.winner_tie_broken is True
        assert sorted(c for c in result.rounds[1].counts if c is not None) == [4, 6]
        winners.add(result.winner)
    assert winners == {B, C}  # never A
    assert ref_irv_possible_winners(IRV_TIED_FOR_LAST, 3) == {B, C}


def test_borda_one_based_scoring_with_unranked_one_is_this_package_plus_one_point_per_ballot():
    for kind, n, ballots, _ in profiles("borda", 300):
        ours = borda_scores(ballots, n)
        assert ref_borda_scores(ballots, n, "one_based_unranked_one") == [score + len(ballots) for score in ours]
        if all(len(ballot) == n for ballot in ballots):  # complete ballots: the conventions coincide
            assert ref_borda_scores(ballots, n, "modified") == [score + len(ballots) for score in ours]
            assert ref_borda_scores(ballots, n, "averaged") == ours


# 21 ballots, 5 candidates:
#   7 D>A>B>C>E,  8 E>B>C>A>D,  3 C>A>B>D>E,  2 A>B>C>E>D,  1 B>C>A>D>E.
#   A beats B 12-9, B beats C 18-3, C beats A 12-9: no Condorcet winner; the
#   Smith set is {A, B, C}, each of whom beats D 14-7 and E 13-8.
#   Instant runoff: first choices A 2, B 1, C 3, D 7, E 8.  B goes (to C), A
#   goes (to C), then C with 6 goes, and D beats E 11-10.
# So "condorcet_irv" elects D, whom two voters in three rank below A, below B
# and below C.  A rule that restricts the runoff to the Smith set could not.
OUTSIDE_THE_SMITH_SET = expand((7, "DABCE"), (8, "EBCAD"), (3, "CABDE"), (2, "ABCED"), (1, "BCADE"))


def test_condorcet_irv_can_elect_a_candidate_outside_the_smith_set():
    m = ref_pairwise(OUTSIDE_THE_SMITH_SET, 5)
    assert m == [[0, 12, 9, 14, 13], [9, 0, 18, 14, 13], [12, 3, 0, 14, 13], [7, 7, 7, 0, 11], [8, 8, 8, 10, 0]]
    assert ref_condorcet_winner(m) is None and ref_smith_set(m) == (A, B, C)
    assert ref_irv_possible_winners(OUTSIDE_THE_SMITH_SET, 5) == {D}
    for seed in SOME_SEEDS:
        result = tally("condorcet_irv", 5, rankings=OUTSIDE_THE_SMITH_SET, tie_seed=seed)
        assert (result.winner, result.details["method"], result.details["smith_set"]) == (D, "irv", [A, B, C])
        assert (result.tie_broken, result.details["winner_tie_broken"]) == (False, False)
        assert [r["counts"] for r in result.details["irv"]["rounds"]] == [
            [2, 1, 3, 7, 8],
            [2, None, 4, 7, 8],
            [None, None, 6, 7, 8],
            [None, None, None, 11, 10],
        ]
        # the rules computed from the matrix all stay inside the Smith set (Borda is not obliged to, but does here)
        for rule in MATRIX_RULES:
            assert tally(rule, 5, pairwise=m, tie_seed=seed).winner in (A, B, C)


# =============================================================================
# 6. The tie-break seed: an empty one is refused unless the caller opts in
# =============================================================================

# Every public function that takes a seed, called on the Tennessee example
# (which has no tie anywhere: the seed is checked regardless).
SEEDED_CALLS = {
    "tie_order": lambda seed, **options: tie_order(4, seed, **options),
    "irv": lambda seed, **options: irv(TENNESSEE, 4, seed, **options).winner,
    "ranked_pairs": lambda seed, **options: ranked_pairs(TENNESSEE_PAIRWISE, seed, **options).winner,
    "schulze": lambda seed, **options: schulze(TENNESSEE_PAIRWISE, seed, **options).winner,
    "minimax": lambda seed, **options: minimax(TENNESSEE_PAIRWISE, seed, **options).winner,
    "copeland": lambda seed, **options: copeland(TENNESSEE_PAIRWISE, seed, **options).winner,
    "borda": lambda seed, **options: borda(TENNESSEE_PAIRWISE, seed, **options).winner,
    "borda_from_rankings": lambda seed, **options: borda_from_rankings(TENNESSEE, 4, seed, **options).winner,
    "tally, rankings": lambda seed, **options: tally("irv", 4, rankings=TENNESSEE, tie_seed=seed, **options).winner,
    "tally, matrix": lambda seed, **options: tally(
        "schulze", 4, pairwise=TENNESSEE_PAIRWISE, tie_seed=seed, **options
    ).winner,
}
UNSEEDED_CALLS = {
    "tie_order": lambda **options: tie_order(4, **options),
    "irv": lambda **options: irv(TENNESSEE, 4, **options).winner,
    "ranked_pairs": lambda **options: ranked_pairs(TENNESSEE_PAIRWISE, **options).winner,
    "schulze": lambda **options: schulze(TENNESSEE_PAIRWISE, **options).winner,
    "minimax": lambda **options: minimax(TENNESSEE_PAIRWISE, **options).winner,
    "copeland": lambda **options: copeland(TENNESSEE_PAIRWISE, **options).winner,
    "borda": lambda **options: borda(TENNESSEE_PAIRWISE, **options).winner,
    "borda_from_rankings": lambda **options: borda_from_rankings(TENNESSEE, 4, **options).winner,
    "tally, rankings": lambda **options: tally("irv", 4, rankings=TENNESSEE, **options).winner,
    "tally, matrix": lambda **options: tally("schulze", 4, pairwise=TENNESSEE_PAIRWISE, **options).winner,
}


@pytest.mark.parametrize("name", sorted(SEEDED_CALLS))
def test_an_empty_seed_is_refused_unless_the_caller_opts_in(name):
    seeded, unseeded = SEEDED_CALLS[name], UNSEEDED_CALLS[name]
    expected = seeded(b"seed")
    # Refused: passed explicitly, left to the default, and with the opt-in spelled out as False.
    for call in (lambda: seeded(b""), unseeded, lambda: seeded(b"", allow_unseeded=False)):
        with pytest.raises(TallyError, match="allow_unseeded=True"):
            call()
    # Accepted with the opt-in, and (no tie in this example) the same answer as with any seed.
    opted_in = seeded(b"", allow_unseeded=True)
    assert opted_in == unseeded(allow_unseeded=True)
    if name == "tie_order":
        assert opted_in == reference_tie_order(4, b"") == (0, 1, 2, 3)
    else:
        assert opted_in == expected
    # The opt-in changes nothing for a real seed.
    assert seeded(b"seed", allow_unseeded=True) == expected


@pytest.mark.parametrize("name", sorted(SEEDED_CALLS))
@pytest.mark.parametrize("not_a_bool", [1, 0, None, "yes", "", b"\x01", [True]])
def test_the_opt_in_must_be_a_real_boolean(name, not_a_bool):
    # A truthy value that is not True must not switch the check off by accident
    # (allow_unseeded=config.get("unseeded") with a string in the config, say).
    for seed in (b"", b"seed"):
        with pytest.raises(TallyError, match="allow_unseeded must be True or False"):
            SEEDED_CALLS[name](seed, allow_unseeded=not_a_bool)


@pytest.mark.parametrize("name", sorted(SEEDED_CALLS))
@pytest.mark.parametrize("not_bytes", ["seed", "", None, 0, 7, bytearray(b"seed"), memoryview(b"seed"), [1, 2], 1.5])
def test_the_seed_must_be_bytes(name, not_bytes):
    for options in ({}, {"allow_unseeded": True}):
        with pytest.raises(TallyError, match="must be bytes"):
            SEEDED_CALLS[name](not_bytes, **options)


def test_check_tie_seed_itself():
    assert check_tie_seed(b"seed") == b"seed"
    assert check_tie_seed(b"\x00") == b"\x00"  # one zero byte is not empty: only the length is looked at
    assert check_tie_seed(b"", True) == b"" == check_tie_seed(b"", allow_unseeded=True)
    for arguments in ((b"",), (b"", False), ("seed",), (None, True), (b"seed", 1), (b"", 1), (b"", "True")):
        with pytest.raises(TallyError):
            check_tie_seed(*arguments)


def test_the_empty_seed_is_refused_before_anything_is_counted_and_whether_or_not_a_tie_arises():
    # Whether a call succeeds must not depend on whether the ballots happen to
    # tie: Tennessee has a clear winner under every rule and is refused all the same.
    for rule in RULES:
        with pytest.raises(TallyError, match="tie-break seed is empty"):
            tally(rule, 4, rankings=TENNESSEE)
        with pytest.raises(TallyError, match="tie-break seed is empty"):
            tally(rule, 4, rankings=[], tie_seed=b"")
        assert tally(rule, 4, rankings=TENNESSEE, allow_unseeded=True) == tally(
            rule, 4, rankings=TENNESSEE, tie_seed=b"", allow_unseeded=True
        )
    # allow_unseeded is keyword-only everywhere: it can never be passed by position by mistake.
    for call in (
        lambda: tie_order(4, b"", True),
        lambda: irv(TENNESSEE, 4, b"", True),
        lambda: schulze(TENNESSEE_PAIRWISE, b"", True),
        lambda: borda_from_rankings(TENNESSEE, 4, b"", True),
    ):
        with pytest.raises(TypeError):
            call()


def test_what_the_opt_in_accepts_is_a_fixed_order_anyone_can_compute():
    # This is why it is an opt-in.  With the empty seed the order is a public
    # constant; for up to five candidates it happens to be 0, 1, 2, ...
    for n in range(2, 6):
        assert tie_order(n, allow_unseeded=True) == tuple(range(n))
    assert tie_order(8, b"", allow_unseeded=True) == reference_tie_order(8, b"") == (0, 7, 1, 2, 3, 5, 6, 4)
    # A perfect three-way cycle: every rule has to fall back on the order, and
    # without a seed candidate 0 wins every time, under every rule.
    cycle = [(0, 1, 2), (1, 2, 0), (2, 0, 1)]
    for rule in RULES:
        result = tally(rule, 3, rankings=cycle, allow_unseeded=True)
        assert (result.winner, result.details["winner_tie_broken"]) == (0, True)
    # With seeds, each of the three wins for some of them.
    assert {tally("schulze", 3, rankings=cycle, tie_seed=bytes([k])).winner for k in range(1, 30)} == {0, 1, 2}


# =============================================================================
# 7. Determinism
# =============================================================================


def result_bytes(rule, n, ballots, seed):
    return canonical_bytes(tally(rule, n, rankings=ballots, tie_seed=seed).to_obj())


def test_results_do_not_depend_on_the_order_or_the_container_of_the_ballots():
    rng = random.Random("ballot order")
    for kind, n, ballots, seed in profiles("ballot order", 150):
        expected = {rule: result_bytes(rule, n, ballots, seed) for rule in RULES}
        rearranged = [
            sorted(ballots),
            list(reversed(ballots)),
            tuple(list(ballots[k]) for k in shuffled(rng, len(ballots))),  # a tuple of lists, shuffled
            [ballots[k] for k in shuffled(rng, len(ballots))],
        ]
        for other in rearranged:
            for rule in RULES:
                assert result_bytes(rule, n, other, seed) == expected[rule], (rule, kind, n, ballots)
        # and counting twice gives the same bytes, of course
        assert {rule: result_bytes(rule, n, ballots, seed) for rule in RULES} == expected


def determinism_digest(count=150):
    """One hash over every rule's result on ``count`` profiles.  Also run in fresh interpreters, below."""
    digest = hashlib.sha256()
    for kind, n, ballots, seed in profiles("determinism", count):
        for rule in RULES:
            obj = tally(rule, n, rankings=ballots, tie_seed=seed).to_obj()
            digest.update(canonical_bytes(obj))
            # Not sorted: this also notices if the order in which a result's
            # keys or list entries were produced ever changed.
            digest.update(json.dumps(obj).encode())
    return digest.hexdigest()


def test_results_do_not_depend_on_python_hash_randomisation():
    """The same tallies in fresh interpreters with different PYTHONHASHSEED values.

    Python randomises the hashes of ``str`` and ``bytes`` per process, which
    changes the iteration order of sets (not of dicts) holding them.  The
    package keeps candidates as integers and never iterates over a set, so
    this is a guard against a regression rather than a known weakness.  It is
    the one test here that is allowed to start a subprocess.
    """
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    script = (
        "import json\n"
        "from tests.unit.test_tally_review import determinism_digest\n"
        "print(json.dumps([determinism_digest(), hash('medivote'), hash(b'medivote')]))\n"
    )
    here = determinism_digest()
    string_hashes = set()
    for hash_seed in ("0", "1", "2718281828"):
        environment = dict(os.environ, PYTHONHASHSEED=hash_seed)
        done = subprocess.run(
            [sys.executable, "-c", script], cwd=root, env=environment, capture_output=True, text=True, timeout=120
        )
        assert done.returncode == 0, done.stderr
        digest, string_hash, bytes_hash = json.loads(done.stdout)
        assert digest == here, hash_seed
        string_hashes.add((string_hash, bytes_hash))
    assert len(string_hashes) == 3  # the three interpreters really did hash differently


# =============================================================================
# 8. The median voter theorem: what it gives and what it does not
# =============================================================================

CONDORCET_RULES = ("condorcet_irv", "ranked_pairs", "schulze", "minimax", "copeland")


def test_black_single_peaked_and_an_odd_number_of_voters():
    # Black's theorem: the median voter's first choice beats every other
    # candidate.  So every rule that elects a Condorcet winner elects it, and
    # no seed is involved.  Instant runoff and Borda are not such rules.
    rng = random.Random("black, odd")
    irv_elsewhere = borda_elsewhere = 0
    for trial in range(300):
        n = 3 + trial % 4
        axis, ballots = random_single_peaked_profile(rng, n, 2 * below(rng, 15) + 1)
        assert is_single_peaked(ballots, n, axis) and find_single_peaked_axis(ballots, n) is not None
        peak = median_peak(ballots, axis)
        positions = sorted(axis.index(ballot[0]) for ballot in ballots)
        assert peak == axis[positions[len(positions) // 2]]
        m = ref_pairwise(ballots, n)
        assert ref_condorcet_winner(m) == peak, (axis, ballots)
        assert ref_smith_set(m) == (peak,)
        for rule in CONDORCET_RULES:
            for seed in SOME_SEEDS[:2]:
                result = tally(rule, n, rankings=ballots, tie_seed=seed)
                assert (result.winner, result.details["winner_tie_broken"]) == (peak, False), (rule, axis, ballots)
        irv_elsewhere += peak not in ref_irv_possible_winners(ballots, n)
        borda_elsewhere += peak not in highest(ref_borda_scores(ballots, n))
    assert irv_elsewhere > 0 and borda_elsewhere > 0


def test_black_with_an_even_number_of_voters_the_two_middle_peaks_are_only_unbeaten():
    rng = random.Random("black, even")
    no_winner = 0
    for trial in range(300):
        n = 3 + trial % 4
        axis, ballots = random_single_peaked_profile(rng, n, 2 * below(rng, 15) + 2)
        m = ref_pairwise(ballots, n)
        positions = sorted(axis.index(ballot[0]) for ballot in ballots)
        middle = {axis[positions[len(positions) // 2 - 1]], axis[positions[len(positions) // 2]]}
        for peak in middle:  # nobody beats either of them ...
            assert all(m[peak][other] >= m[other][peak] for other in range(n)), (axis, ballots)
        champion = ref_condorcet_winner(m)
        if len(middle) == 1:  # ... and if they coincide that candidate beats everybody
            assert median_peak(ballots, axis) == champion == sole(middle)
        else:
            assert median_peak(ballots, axis) is None
            assert champion is None or champion in middle
            no_winner += champion is None
    assert no_winner > 0


def test_what_the_median_voter_theorem_does_not_promise():
    # Two voters at opposite ends of the axis A - B - C: single-peaked, but
    # every pair ties.  No Condorcet winner, and every rule needs the seed.
    two = [(A, B, C), (C, B, A)]
    assert is_single_peaked(two, 3, (A, B, C)) and median_peak(two, (A, B, C)) is None
    assert condorcet_winner(pairwise_matrix(two, 3)) is None
    for rule in RULES:
        assert tally(rule, 3, rankings=two, tie_seed=b"seed").details["winner_tie_broken"] is True
    # Preferences that fit no axis at all: the theorem is silent, and a cycle is possible.
    cycle = [(A, B, C), (B, C, A), (C, A, B)]
    assert find_single_peaked_axis(cycle, 3) is None
    assert condorcet_winner(pairwise_matrix(cycle, 3)) is None and smith_set(pairwise_matrix(cycle, 3)) == (A, B, C)
    # Truncated ballots: single-peakedness is not defined for them here.
    with pytest.raises(TallyError):
        is_single_peaked([(A, B)], 3, (A, B, C))


def test_borda_can_pass_over_the_median_voters_favourite():
    # Eleven voters at 0, 1, ..., 10 on a line, candidates at 5.25, 6.25, 8.25
    # and 10.25 (in quarters, to stay in integers), every voter ranking the
    # candidates by distance.  Single-peaked by construction.
    places = (21, 25, 33, 41)
    ballots = [tuple(sorted(range(4), key=lambda c: abs(places[c] - 4 * voter))) for voter in range(11)]
    assert ballots == expand((6, "ABCD"), (1, "BACD"), (1, "BCAD"), (1, "CBDA"), (1, "CDBA"), (1, "DCBA"))
    assert is_single_peaked(ballots, 4, (A, B, C, D)) and median_peak(ballots, (A, B, C, D)) == A
    m = pairwise_matrix(ballots, 4)
    # A is the median voter's favourite, the first choice of six voters in
    # eleven, and beats B 6-5, C 7-4 and D 8-3 ...
    assert [(m[A][other], m[other][A]) for other in (B, C, D)] == [(6, 5), (7, 4), (8, 3)]
    assert condorcet_winner(m) == A
    for rule in CONDORCET_RULES + ("irv",):
        assert tally(rule, 4, rankings=ballots, tie_seed=b"seed").winner == A
    # ... and the Borda count elects B, who is nearly everybody's second choice.
    result = tally("borda", 4, rankings=ballots, tie_seed=b"seed")
    assert result.details["scores"] == [21, 22, 17, 6] == ref_borda_scores(ballots, 4)
    assert result.winner == B and result.details["winner_tie_broken"] is False
