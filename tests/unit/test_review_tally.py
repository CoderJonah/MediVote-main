"""Independent review of the counting code (round 4).

Everything here is checked against slow implementations written in this file
from the rules as docs/TALLY_RULES.md states them, sharing no code with
``medivote.tally``:

* the seven counting rules, on random profiles with truncated and blank
  ballots, exact ties, two candidates, the largest candidate count, one
  ballot, no ballots and identical ballots;
* what the two tie flags promise, proved for three and four candidates by
  counting under *every* tie-break order (through seeds that produce each);
* the single-peaked test, against three independent deciders: trying every
  axis with the literal definition, a backtracking search over axes, and the
  forbidden-substructure characterisation of Ballester and Haeringer (2011);
* the median voter theorem itself on random single-peaked profiles;
* the tie-break order: the exact hash, uniformity (fixed seeds, so the test
  is deterministic), independence of ballot order, the refusal of an empty
  seed at every entry point;
* every sentence the explanation's agreement paragraph can print, against a
  recount.
"""

from __future__ import annotations

import hashlib
import itertools
import random
import re
from typing import Any, Sequence

import pytest

from medivote.errors import TallyError
from medivote.tally import (
    MAX_CANDIDATES,
    RULES,
    borda,
    borda_from_rankings,
    borda_scores,
    borda_scores_from_pairwise,
    compare_rules,
    condorcet_winner,
    copeland,
    explain,
    find_single_peaked_axis,
    irv,
    is_single_peaked,
    margin_summary,
    minimax,
    pairwise_matrix,
    ranked_pairs,
    schulze,
    single_peaked_report,
    smith_set,
    strongest_paths,
    tally,
    tie_order,
    tie_report,
)

Ballot = tuple[int, ...]

# ---------------------------------------------------------------------------
# Slow, obviously correct implementations
# ---------------------------------------------------------------------------


def o_tie_order(n: int, seed: bytes) -> tuple[int, ...]:
    """SHA-256 only: sha256(sha256(tag) * 2 || len(seed) || seed || len(index) || index), ascending."""
    tag = hashlib.sha256(b"medivote/tally/tie").digest()

    def key(index: int) -> bytes:
        part = index.to_bytes(4, "big")
        return hashlib.sha256(tag + tag + len(seed).to_bytes(8, "big") + seed + (4).to_bytes(8, "big") + part).digest()

    return tuple(sorted(range(n), key=lambda index: (key(index), index)))


def o_prefers(ballot: Ballot, i: int, j: int) -> bool:
    """The ballot ranks ``i``, and either ranks ``j`` later or leaves ``j`` out."""
    if i not in ballot:
        return False
    if j not in ballot:
        return True
    return ballot.index(i) < ballot.index(j)


def o_matrix(ballots: Sequence[Ballot], n: int) -> list[list[int]]:
    return [[0 if i == j else sum(1 for b in ballots if o_prefers(b, i, j)) for j in range(n)] for i in range(n)]


def o_condorcet(m: Sequence[Sequence[int]]) -> int | None:
    n = len(m)
    found = [i for i in range(n) if all(m[i][j] > m[j][i] for j in range(n) if j != i)]
    assert len(found) <= 1
    return found[0] if found else None


def o_smith(m: Sequence[Sequence[int]]) -> tuple[int, ...]:
    """Smallest non-empty set whose members all beat every outsider, by trying every set."""
    n = len(m)
    for size in range(1, n + 1):
        for group in itertools.combinations(range(n), size):
            if all(m[i][j] > m[j][i] for i in group for j in range(n) if j not in group):
                return group
    raise AssertionError("the set of all candidates always qualifies")


def o_irv(ballots: Sequence[Ballot], n: int, order: Sequence[int]) -> tuple[int | None, tuple[int, ...], list[Any]]:
    """Winner, order of finish, and per round (counts, exhausted, eliminated or None)."""
    place = {c: k for k, c in enumerate(order)}
    standing = set(range(n))
    history: list[dict[int, int]] = []
    eliminated: list[int] = []
    rounds: list[Any] = []
    while True:
        counts = {c: 0 for c in standing}
        exhausted = 0
        for ballot in ballots:
            top = next((c for c in ballot if c in standing), None)
            if top is None:
                exhausted += 1
            else:
                counts[top] += 1
        history.append(counts)
        continuing = len(ballots) - exhausted
        if continuing == 0:
            rounds.append((counts, exhausted, None))
            return None, (), rounds
        best = max(counts.values())
        if 2 * best > continuing or len(standing) == 1:
            (winner,) = [c for c in standing if counts[c] == best]
            others = sorted(
                (c for c in standing if c != winner),
                key=lambda c: (tuple(-earlier[c] for earlier in reversed(history)), place[c]),
            )
            rounds.append((counts, exhausted, None))
            return winner, (winner, *others, *reversed(eliminated)), rounds
        fewest = min(counts.values())
        tied = [c for c in standing if counts[c] == fewest]
        for earlier in reversed(history[:-1]):
            if len(tied) == 1:
                break
            low = min(earlier[c] for c in tied)
            tied = [c for c in tied if earlier[c] == low]
        loser = max(tied, key=lambda c: place[c])
        rounds.append((counts, exhausted, loser))
        standing.remove(loser)
        eliminated.append(loser)


def o_reaches(edges: set[tuple[int, int]], start: int, goal: int, n: int) -> bool:
    seen = {start}
    stack = [start]
    while stack:
        x = stack.pop()
        if x == goal:
            return True
        for y in range(n):
            if (x, y) in edges and y not in seen:
                seen.add(y)
                stack.append(y)
    return False


def o_extension(edges: set[tuple[int, int]], order: Sequence[int], n: int) -> tuple[tuple[int, ...], bool]:
    place = {c: k for k, c in enumerate(order)}
    remaining = set(range(n))
    ranking: list[int] = []
    used = False
    while remaining:
        free = [c for c in remaining if not any((d, c) in edges for d in remaining if d != c)]
        assert free, "cycle"
        used = used or len(free) > 1
        chosen = min(free, key=lambda c: place[c])
        ranking.append(chosen)
        remaining.remove(chosen)
    return tuple(ranking), used


def o_ranked_pairs(m: Sequence[Sequence[int]], order: Sequence[int]) -> tuple[int | None, tuple[int, ...], bool]:
    n = len(m)
    if not any(any(row) for row in m):
        return None, (), False
    place = {c: k for k, c in enumerate(order)}
    victories = [(m[i][j], i, j) for i in range(n) for j in range(n) if i != j and m[i][j] > m[j][i]]
    edges: set[tuple[int, int]] = set()
    used = False
    for strength in sorted({v[0] for v in victories}, reverse=True):
        group = [(w, l) for s, w, l in victories if s == strength]
        open_pairs = [(w, l) for w, l in group if not o_reaches(edges, l, w, n)]
        trial = edges | set(open_pairs)
        if all(not o_reaches(trial, l, w, n) for w, l in trial):
            edges = trial
            continue
        used = True
        for w, l in sorted(group, key=lambda pair: (place[pair[0]], -place[pair[1]])):
            if not o_reaches(edges, l, w, n):
                edges.add((w, l))
    ranking, extension_used = o_extension(edges, order, n)
    return ranking[0], ranking, used or extension_used


def o_path_strength_all_paths(m: Sequence[Sequence[int]], a: int, b: int) -> int:
    """Strongest path of victories from a to b by walking every simple path."""
    n = len(m)
    best = 0

    def walk(x: int, seen: frozenset[int], weakest: int) -> None:
        nonlocal best
        if x == b:
            best = max(best, weakest)
            return
        for y in range(n):
            if y not in seen and m[x][y] > m[y][x]:
                walk(y, seen | {y}, min(weakest, m[x][y]))

    walk(a, frozenset({a}), 10**30)
    return best


def o_strengths_by_threshold(m: Sequence[Sequence[int]]) -> list[list[int]]:
    """p[i][j] = the largest t such that j is reachable from i using only victories of at least t votes."""
    n = len(m)
    p = [[0] * n for _ in range(n)]
    for t in sorted({m[i][j] for i in range(n) for j in range(n) if i != j and m[i][j] > m[j][i]}, reverse=True):
        nexts = [[j for j in range(n) if j != i and m[i][j] > m[j][i] and m[i][j] >= t] for i in range(n)]
        for i in range(n):
            seen = {i}
            stack = [i]
            while stack:
                for y in nexts[stack.pop()]:
                    if y not in seen:
                        seen.add(y)
                        stack.append(y)
                        if p[i][y] == 0:
                            p[i][y] = t
    return p


def o_schulze(m: Sequence[Sequence[int]], order: Sequence[int]) -> tuple[int | None, tuple[int, ...], bool]:
    n = len(m)
    if not any(any(row) for row in m):
        return None, (), False
    p = o_strengths_by_threshold(m)
    edges = {(i, j) for i in range(n) for j in range(n) if i != j and p[i][j] > p[j][i]}
    ranking, used = o_extension(edges, order, n)
    return ranking[0], ranking, used


def o_by_score(
    scores: Sequence[int], order: Sequence[int], highest: bool, any_preference: bool
) -> tuple[int | None, tuple[int, ...], bool]:
    if not any_preference:
        return None, (), False
    place = {c: k for k, c in enumerate(order)}
    ranking = tuple(sorted(range(len(scores)), key=lambda c: (-scores[c] if highest else scores[c], place[c])))
    return ranking[0], ranking, len(set(scores)) < len(scores)


def o_minimax_scores(m: Sequence[Sequence[int]]) -> list[int]:
    n = len(m)
    return [max([m[j][i] for j in range(n) if j != i and m[j][i] > m[i][j]], default=0) for i in range(n)]


def o_copeland_scores(m: Sequence[Sequence[int]]) -> list[int]:
    n = len(m)
    return [
        sum(1 for j in range(n) if j != i and m[i][j] > m[j][i]) - sum(1 for j in range(n) if j != i and m[i][j] < m[j][i])
        for i in range(n)
    ]


def o_borda_scores(ballots: Sequence[Ballot], n: int) -> list[int]:
    scores = [0] * n
    for ballot in ballots:
        for k, candidate in enumerate(ballot):
            scores[candidate] += n - 1 - k
    return scores


def o_all(rule: str, ballots: Sequence[Ballot], n: int, order: Sequence[int]) -> tuple[int | None, tuple[int, ...], bool | None]:
    """(winner, ranking, tie_broken or None where this file has no independent flag) under ``rule``."""
    m = o_matrix(ballots, n)
    preference = any(any(row) for row in m)
    if rule == "irv":
        winner, ranking, _ = o_irv(ballots, n, order)
        return winner, ranking, None
    if rule == "condorcet_irv":
        winner, ranking, _ = o_irv(ballots, n, order)
        champion = o_condorcet(m)
        if champion is None:
            return winner, ranking, None
        return champion, (champion, *(c for c in ranking if c != champion)), None
    if rule == "ranked_pairs":
        return o_ranked_pairs(m, order)
    if rule == "schulze":
        return o_schulze(m, order)
    if rule == "minimax":
        return o_by_score(o_minimax_scores(m), order, False, preference)
    if rule == "copeland":
        return o_by_score(o_copeland_scores(m), order, True, preference)
    assert rule == "borda"
    return o_by_score(o_borda_scores(ballots, n), order, True, preference)


def random_ballot(rng: random.Random, n: int, truncated: bool) -> Ballot:
    ballot = list(range(n))
    rng.shuffle(ballot)
    if truncated and rng.random() < 0.4:
        ballot = ballot[: rng.randrange(0, n + 1)]
    return tuple(ballot)


def random_profile(rng: random.Random, n: int) -> list[Ballot]:
    """Small electorates (so exact ties are common), sometimes truncated, sometimes clustered."""
    size = rng.choice([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 20, 40])
    truncated = rng.random() < 0.5
    if rng.random() < 0.3 and size:
        pool = [random_ballot(rng, n, truncated) for _ in range(rng.randrange(1, 4))]
        return [rng.choice(pool) for _ in range(size)]
    return [random_ballot(rng, n, truncated) for _ in range(size)]


def seed_for(rng: random.Random) -> bytes:
    return rng.randbytes(8)


# ---------------------------------------------------------------------------
# A. The counting rules against the slow implementations
# ---------------------------------------------------------------------------


def check_profile(ballots: Sequence[Ballot], n: int, seed: bytes) -> None:
    order = o_tie_order(n, seed)
    assert tie_order(n, seed) == order
    m = o_matrix(ballots, n)
    assert pairwise_matrix(ballots, n) == m
    preference = any(any(row) for row in m)
    for rule in RULES:
        result = tally(rule, n, rankings=ballots, tie_seed=seed)
        winner, ranking, flag = o_all(rule, ballots, n, order)
        where = (rule, n, list(ballots), seed.hex())
        assert (result.winner, result.ranking) == (winner, ranking), where
        if flag is not None:
            assert result.tie_broken is flag, where
        assert [list(row) for row in result.pairwise] == m
        assert result.ballots == len(ballots)
        assert result.condorcet_winner == o_condorcet(m)
        assert result.irv_winner == o_irv(ballots, n, order)[0]
        assert (result.winner is None) == (not preference) and (result.ranking == ()) == (not preference)
        if result.winner is not None:
            assert sorted(result.ranking) == list(range(n)) and result.ranking[0] == result.winner
        if result.condorcet_winner is not None and rule != "irv" and rule != "borda":
            assert result.winner == result.condorcet_winner, where  # the five Condorcet rules
        if rule not in ("irv", "condorcet_irv"):  # the same from the matrix alone
            from_matrix = tally(rule, n, pairwise=m, tie_seed=seed)
            assert (from_matrix.winner, from_matrix.ranking, from_matrix.tie_broken) == (
                result.winner,
                result.ranking,
                result.tie_broken,
            ), where
    # The rule functions themselves, and what they record.
    slow = o_irv(ballots, n, order)
    count = irv(ballots, n, seed)
    assert (count.winner, count.ranking) == slow[:2]
    assert len(count.rounds) == len(slow[2])
    for entry, (counts, exhausted, out) in zip(count.rounds, slow[2]):
        assert [entry.counts[c] if c in counts else None for c in range(n)] == list(entry.counts)
        assert {c: v for c, v in enumerate(entry.counts) if v is not None} == counts
        assert (entry.exhausted, entry.eliminated) == (exhausted, out)
        assert entry.continuing == len(ballots) - exhausted and entry.threshold == entry.continuing // 2 + 1
    assert minimax(m, seed).details["scores"] == o_minimax_scores(m)
    assert copeland(m, seed).details["scores"] == o_copeland_scores(m)
    assert borda(m, seed).details["scores"] == o_borda_scores(ballots, n) == borda_scores(ballots, n)
    assert borda_scores_from_pairwise(m) == o_borda_scores(ballots, n)
    assert borda_from_rankings(ballots, n, seed).ranking == borda(m, seed).ranking
    assert strongest_paths(m) == o_strengths_by_threshold(m)
    assert schulze(m, seed).ranking == o_schulze(m, order)[1] and ranked_pairs(m, seed).ranking == o_ranked_pairs(m, order)[1]
    assert condorcet_winner(m) == o_condorcet(m)
    if n <= 7:
        assert smith_set(m) == o_smith(m)


@pytest.mark.parametrize("n, profiles", [(2, 150), (3, 300), (4, 250), (5, 150), (6, 80), (7, 40)])
def test_every_rule_against_a_slow_recount_on_random_profiles(n, profiles):
    rng = random.Random(4000 + n)
    for _ in range(profiles):
        check_profile(random_profile(rng, n), n, seed_for(rng))


@pytest.mark.slow
@pytest.mark.parametrize("n", [3, 4, 5, 6, 8, 10])
def test_every_rule_against_a_slow_recount_on_many_more_profiles(n):
    rng = random.Random(9000 + n)
    for _ in range(1500 if n <= 5 else 400):
        check_profile(random_profile(rng, n), n, seed_for(rng))


def test_schulze_strengths_against_walking_every_path():
    rng = random.Random(77)
    for _ in range(150):
        n = rng.randrange(2, 6)
        m = o_matrix(random_profile(rng, n), n)
        walked = [[0 if i == j else o_path_strength_all_paths(m, i, j) for j in range(n)] for i in range(n)]
        assert strongest_paths(m) == walked == o_strengths_by_threshold(m)


def test_edge_profiles_under_every_rule():
    seed = b"review-edge"
    for n in (2, 3, 5):
        full = tuple(range(n))
        for ballots in (
            [],  # no ballots
            [()],  # one blank ballot
            [(), (), ()],  # only blank ballots
            [full],  # a single ballot
            [(n - 1,)],  # a single bullet vote
            [full] * 9,  # all ballots identical
            [full, tuple(reversed(full))],  # a perfect two-way tie
            [tuple((i + k) % n for i in range(n)) for k in range(n)],  # the full cycle: every candidate alike
            [(c,) for c in range(n)],  # one bullet vote each
        ):
            check_profile(ballots, n, seed)
    for rule in RULES:  # nobody is elected from the seed alone
        for ballots in ([], [()], [(), ()]):
            result = tally(rule, 3, rankings=ballots, tie_seed=seed)
            assert (result.winner, result.ranking, result.tie_broken) == (None, (), False)
            assert result.details["winner_tie_broken"] is False and result.ballots == len(ballots)


def test_a_single_candidate_and_too_many_candidates_are_refused_everywhere():
    for n in (1, 0, -1, MAX_CANDIDATES + 1, True, 2.0, "3", None):
        for rule in RULES:
            with pytest.raises(TallyError):
                tally(rule, n, rankings=[], tie_seed=b"s")  # type: ignore[arg-type]
        with pytest.raises(TallyError):
            tie_order(n, b"s")  # type: ignore[arg-type]
        with pytest.raises(TallyError):
            single_peaked_report(n, [])  # type: ignore[arg-type]
        with pytest.raises(TallyError):
            compare_rules(n, rankings=[], tie_seed=b"s")  # type: ignore[arg-type]
    for matrix in ([[0]], [], [[0, 1], [1]]):
        for function in (ranked_pairs, schulze, minimax, copeland, borda):
            with pytest.raises(TallyError):
                function(matrix, b"s")


def test_the_largest_candidate_count_against_the_slow_recount():
    n = MAX_CANDIDATES
    rng = random.Random(64)
    ballots = [random_ballot(rng, n, True) for _ in range(11)] + [tuple(range(n))] * 2 + [()]
    check_profile(ballots, n, b"sixty-four")
    check_profile([tuple(range(n))], n, b"one ballot")
    check_profile([], n, b"none")
    check_profile([(c,) for c in range(n)], n, b"all tied")  # 64 candidates with one vote each: 63 seeded eliminations


# -- what the tie flags promise, under every tie-break order ----------------------


def seeds_for_every_order(n: int) -> dict[tuple[int, ...], bytes]:
    found: dict[tuple[int, ...], bytes] = {}
    counter = 0
    wanted = len(list(itertools.permutations(range(n))))
    while len(found) < wanted:
        seed = b"order-%d" % counter
        found.setdefault(o_tie_order(n, seed), seed)
        counter += 1
    return found


ORDER_SEEDS = {n: seeds_for_every_order(n) for n in (3, 4)}
EXACT_WINNER_FLAG = ("schulze", "minimax", "copeland", "borda")


def check_flags_under_every_order(ballots: Sequence[Ballot], n: int) -> None:
    for rule in RULES:
        results = [tally(rule, n, rankings=ballots, tie_seed=seed) for seed in ORDER_SEEDS[n].values()]
        winners = {r.winner for r in results}
        rankings = {r.ranking for r in results}
        where = (rule, n, list(ballots))
        for order, r in zip(ORDER_SEEDS[n], results):
            assert (r.winner, r.ranking) == o_all(rule, ballots, n, order)[:2], where
        if not all(r.tie_broken for r in results):
            # "If it is False those are the same for every seed."
            assert len(rankings) == 1 and len(winners) == 1, where
        if not all(r.details["winner_tie_broken"] for r in results):
            # "If it is False the winner is the same for every seed."
            assert len(winners) == 1, where
        if rule in EXACT_WINNER_FLAG and results[0].winner is not None:
            # "It is exact for Schulze, minimax, Copeland and Borda": True means some seed elects someone else.
            assert len({r.details["winner_tie_broken"] for r in results}) == 1, where
            assert results[0].details["winner_tie_broken"] is (len(winners) > 1), where
        if len(rankings) > 1:
            assert all(r.tie_broken for r in results), where  # the order mattered, so every count must say so


@pytest.mark.parametrize("n, profiles", [(3, 220), (4, 60)])
def test_tie_flags_are_true_to_their_promise_under_every_tie_break_order(n, profiles):
    rng = random.Random(500 + n)
    for _ in range(profiles):
        check_flags_under_every_order(random_profile(rng, n), n)


@pytest.mark.slow
@pytest.mark.parametrize("n, profiles", [(3, 1500), (4, 300)])
def test_tie_flags_under_every_tie_break_order_on_many_more_profiles(n, profiles):
    rng = random.Random(700 + n)
    for _ in range(profiles):
        check_flags_under_every_order(random_profile(rng, n), n)


def test_results_do_not_depend_on_ballot_order_or_container_type():
    rng = random.Random(31)
    for _ in range(40):
        n = rng.randrange(2, 7)
        ballots = random_profile(rng, n)
        seed = seed_for(rng)
        shuffled = list(ballots)
        rng.shuffle(shuffled)
        as_lists = [list(b) for b in reversed(ballots)]
        for rule in RULES:
            first = tally(rule, n, rankings=ballots, tie_seed=seed).to_obj()
            assert tally(rule, n, rankings=shuffled, tie_seed=seed).to_obj() == first
            assert tally(rule, n, rankings=as_lists, tie_seed=seed).to_obj() == first
        assert compare_rules(n, rankings=ballots, tie_seed=seed).to_obj() == compare_rules(
            n, rankings=shuffled, tie_seed=seed
        ).to_obj()
        assert single_peaked_report(n, ballots).to_obj() == single_peaked_report(n, shuffled).to_obj()
        assert tie_report(n, rankings=ballots, tie_seed=seed).to_obj() == tie_report(
            n, rankings=shuffled, tie_seed=seed
        ).to_obj()


# ---------------------------------------------------------------------------
# A. Single-peaked: three independent deciders
# ---------------------------------------------------------------------------


def o_single_peaked_on(ranking: Ballot, axis: Sequence[int]) -> bool:
    """The literal definition: for every k the top k candidates sit next to one another on the axis."""
    place = {c: k for k, c in enumerate(axis)}
    for k in range(1, len(ranking) + 1):
        places = sorted(place[c] for c in ranking[:k])
        if places[-1] - places[0] != k - 1:
            return False
    return True


def o_axes_by_trying_all(rankings: Sequence[Ballot], n: int) -> list[tuple[int, ...]]:
    distinct = set(rankings)
    return [axis for axis in itertools.permutations(range(n)) if all(o_single_peaked_on(r, axis) for r in distinct)]


def o_axis_by_backtracking(rankings: Sequence[Ballot], n: int) -> tuple[int, ...] | None:
    """Exhaustive search over axes built left to right.

    A ranking is single-peaked on an axis exactly when it never ranks the
    middle one of three candidates (in axis order) below both others.  A
    prefix that already breaks that for some ranking is abandoned; nothing
    else is pruned, so "None" means every axis was ruled out.
    """
    places = [{c: k for k, c in enumerate(r)} for r in set(rankings)]
    worst: dict[tuple[int, int, int], set[int]] = {}
    for a, b, c in itertools.combinations(range(n), 3):
        worst[(a, b, c)] = {max((a, b, c), key=lambda x: p[x]) for p in places}

    def middle_allowed(left: int, mid: int, right: int) -> bool:
        return mid not in worst[tuple(sorted((left, mid, right)))]  # type: ignore[index]

    def extend(axis: list[int], rest: set[int]) -> tuple[int, ...] | None:
        if not rest:
            return tuple(axis)
        for x in sorted(rest):
            if all(middle_allowed(axis[i], axis[j], x) for i in range(len(axis)) for j in range(i + 1, len(axis))):
                found = extend(axis + [x], rest - {x})
                if found is not None:
                    return found
        return None

    return extend([], set(range(n)))


def o_single_peaked_by_forbidden_patterns(rankings: Sequence[Ballot], n: int) -> bool:
    """Ballester and Haeringer (2011): single-peaked on some axis exactly when the profile is

    * worst-restricted: among any three candidates, at most two are ranked last of the three by somebody; and
    * free of the two-voter, four-candidate pattern  a > b > c and d > b  for one voter,
      c > b > a and d > b  for the other.
    """
    places = [{c: k for k, c in enumerate(r)} for r in set(rankings)]
    for trio in itertools.combinations(range(n), 3):
        if len({max(trio, key=lambda x: p[x]) for p in places}) == 3:
            return False
    for p, q in itertools.permutations(places, 2):
        for b in range(n):
            above_both = [d for d in range(n) if d != b and p[d] < p[b] and q[d] < q[b]]
            if not above_both:
                continue
            firsts = [a for a in range(n) if p[a] < p[b] and q[b] < q[a]]  # a > b for p, b > a for q
            lasts = [c for c in range(n) if p[b] < p[c] and q[c] < q[b]]  # b > c for p, c > b for q
            for a in firsts:
                for c in lasts:
                    if any(d != a and d != c for d in above_both):
                        return False
    return True


def random_single_peaked_ranking(rng: random.Random, axis: Sequence[int]) -> Ballot:
    low = high = rng.randrange(len(axis))
    ranking = [axis[low]]
    while len(ranking) < len(axis):
        if low > 0 and (high == len(axis) - 1 or rng.random() < 0.5):
            low -= 1
            ranking.append(axis[low])
        else:
            high += 1
            ranking.append(axis[high])
    return tuple(ranking)


def single_peaked_trial(rng: random.Random, n: int) -> list[Ballot]:
    """A profile near the boundary: single-peaked, or single-peaked but for one swap or one stray ranking."""
    axis = list(range(n))
    rng.shuffle(axis)
    kind = rng.randrange(5)
    if kind == 0:
        return [random_ballot(rng, n, False) for _ in range(rng.randrange(1, 4))]
    profile = [random_single_peaked_ranking(rng, axis) for _ in range(rng.randrange(1, 7))]
    if kind == 1:
        victim = list(profile[rng.randrange(len(profile))])
        k = rng.randrange(n - 1)
        victim[k], victim[k + 1] = victim[k + 1], victim[k]
        profile.append(tuple(victim))
    elif kind == 2:
        profile.append(random_ballot(rng, n, False))
    elif kind == 3:
        victim = list(profile[rng.randrange(len(profile))])
        i, j = rng.randrange(n), rng.randrange(n)
        victim[i], victim[j] = victim[j], victim[i]
        profile.append(tuple(victim))
    return profile


def check_single_peaked_verdict(profile: Sequence[Ballot], n: int, *, try_all: bool, backtrack: bool) -> bool:
    axis = find_single_peaked_axis(profile, n)
    expected = o_single_peaked_by_forbidden_patterns(profile, n)
    if try_all:
        every = o_axes_by_trying_all(profile, n)
        assert expected is bool(every), (n, profile)
        if axis is not None:
            assert axis in every
    if backtrack:
        found = o_axis_by_backtracking(profile, n)
        assert (found is not None) is expected, (n, profile)
        if found is not None:
            assert all(o_single_peaked_on(r, found) for r in profile)
    assert (axis is not None) is expected, (n, profile, axis)
    if axis is not None:
        assert sorted(axis) == list(range(n)) and all(o_single_peaked_on(r, axis) for r in profile)
        assert is_single_peaked(profile, n, axis) and is_single_peaked(profile, n, tuple(reversed(axis)))
    report = single_peaked_report(n, profile)
    assert report.single_peaked is expected and report.verdict == "exact"
    assert report.fitting_ballots == sum(1 for r in profile if o_single_peaked_on(r, report.axis))
    assert (report.fitting_ballots == len(profile)) is expected  # never "not single-peaked" with a line that fits all
    return expected


@pytest.mark.parametrize(
    "n, profiles, try_all, backtrack",
    [(2, 30, True, True), (3, 200, True, True), (4, 300, True, True), (5, 250, True, True), (6, 120, True, True),
     (7, 12, True, True), (8, 150, False, True), (9, 100, False, True), (10, 60, False, True), (12, 40, False, False),
     (16, 25, False, False), (24, 6, False, False)],
)  # fmt: skip
def test_single_peaked_verdict_against_three_independent_deciders(n, profiles, try_all, backtrack):
    rng = random.Random(1200 + n)
    verdicts = [
        check_single_peaked_verdict(single_peaked_trial(rng, n), n, try_all=try_all, backtrack=backtrack)
        for _ in range(profiles)
    ]
    if n >= 3:
        assert any(verdicts) and not all(verdicts)  # both answers were exercised


@pytest.mark.slow
@pytest.mark.parametrize(
    "n, profiles, try_all, backtrack",
    [(4, 3000, True, True), (5, 2500, True, True), (6, 1200, True, True), (7, 150, True, True), (8, 25, True, True),
     (9, 1200, False, True), (10, 500, False, True), (11, 150, False, True), (12, 80, False, True),
     (16, 150, False, False), (32, 12, False, False)],
)  # fmt: skip
def test_single_peaked_verdict_on_many_more_profiles(n, profiles, try_all, backtrack):
    rng = random.Random(8800 + n)
    for _ in range(profiles):
        check_single_peaked_verdict(single_peaked_trial(rng, n), n, try_all=try_all, backtrack=backtrack)


def test_single_peaked_verdict_on_every_pair_and_triple_of_rankings_of_four_candidates():
    """Exhaustive, not sampled: all 24 * 24 pairs and a third of all triples of rankings of four candidates."""
    every = list(itertools.permutations(range(4)))
    axes = {r: {a for a in every if o_single_peaked_on(r, a)} for r in every}
    for first in every:
        for second in every:
            common = axes[first] & axes[second]
            found = find_single_peaked_axis([first, second], 4)
            assert (found is not None) is bool(common) and (found is None or found in common)
            for third in every[::3]:
                three = common & axes[third]
                found = find_single_peaked_axis([first, second, third], 4)
                assert (found is not None) is bool(three) and (found is None or found in three)


def test_single_peaked_at_the_largest_candidate_count():
    n = MAX_CANDIDATES
    rng = random.Random(6464)
    axis = list(range(n))
    rng.shuffle(axis)
    profile = [random_single_peaked_ranking(rng, axis) for _ in range(40)]
    found = find_single_peaked_axis(profile, n)
    assert found is not None and all(o_single_peaked_on(r, found) for r in profile)
    report = single_peaked_report(n, profile)
    assert report.single_peaked and report.search == "exact" and report.verdict == "exact"
    spoiled = list(profile[0])
    spoiled[3], spoiled[40] = spoiled[40], spoiled[3]
    broken = profile + [tuple(spoiled)]
    assert o_single_peaked_by_forbidden_patterns(broken[:6] + broken[-1:], n) is False
    report = single_peaked_report(n, broken)
    assert not report.single_peaked and report.verdict == "exact" and report.search == "greedy"
    assert report.fitting_ballots == sum(1 for r in broken if o_single_peaked_on(r, report.axis)) < len(broken)


def test_best_axis_is_the_best_when_every_axis_was_tried_and_a_lower_bound_otherwise():
    rng = random.Random(909)
    kinds = set()
    for _ in range(120):
        n = rng.randrange(3, 10)
        profile = [random_ballot(rng, n, rng.random() < 0.3) for _ in range(rng.randrange(1, 9))]
        complete = [r for r in profile if len(r) == n]
        report = single_peaked_report(n, profile)
        assert (report.ballots, report.complete_ballots) == (len(profile), len(complete))
        on_axis = sum(1 for r in complete if o_single_peaked_on(r, report.axis))
        assert report.fitting_ballots == on_axis
        kinds.add(report.search)
        if n <= 6:
            best = max(sum(1 for r in complete if o_single_peaked_on(r, a)) for a in itertools.permutations(range(n)))
            assert report.single_peaked is (best == len(complete))
            if report.search in ("exact", "exhaustive"):
                assert on_axis == best
            else:
                assert on_axis <= best
    assert kinds == {"exact", "exhaustive", "greedy"}


def o_median_peaks(profile: Sequence[Ballot], axis: Sequence[int]) -> tuple[int, int]:
    place = {c: k for k, c in enumerate(axis)}
    peaks = sorted(place[r[0]] for r in profile)
    return axis[peaks[(len(peaks) - 1) // 2]], axis[peaks[len(peaks) // 2]]


@pytest.mark.parametrize("n", [2, 3, 4, 5, 7, 10])
def test_the_median_voter_theorem_holds_on_random_single_peaked_profiles(n):
    rng = random.Random(300 + n)
    outcomes = set()
    for _ in range(150):
        axis = list(range(n))
        rng.shuffle(axis)
        pool = [random_single_peaked_ranking(rng, axis) for _ in range(rng.randrange(1, 6))]
        profile = [rng.choice(pool) for _ in range(rng.randrange(1, 14))]
        report = single_peaked_report(n, profile)
        assert report.single_peaked and report.matches_theorem is True and report.verdict == "exact"
        lower, upper = o_median_peaks(profile, report.axis)
        champion = o_condorcet(o_matrix(profile, n))
        assert report.condorcet_winner == champion
        assert report.median_peaks == ((lower,) if lower == upper else (lower, upper))
        if lower == upper:  # the theorem: the middle voter's first choice wins every head-to-head contest
            assert champion == lower == report.median_peak and report.prediction == "condorcet_winner"
        else:  # two middle voters who differ: their first choices tie, so nobody wins every contest
            m = o_matrix(profile, n)
            assert m[lower][upper] == m[upper][lower] and champion is None and report.median_peak is None
            assert report.prediction == "no_condorcet_winner" and len(profile) % 2 == 0
        outcomes.add(report.prediction)
        # A Condorcet rule therefore elects the median voter's first choice.
        if lower == upper:
            assert tally("condorcet_irv", n, rankings=profile, tie_seed=b"m").winner == lower
    assert "condorcet_winner" in outcomes


def test_truncated_ballots_are_set_aside_and_never_called_single_peaked():
    report = single_peaked_report(3, [(0,), (1,), (2,)])
    assert (report.ballots, report.complete_ballots, report.single_peaked) == (3, 0, True)
    assert report.matches_theorem is None and report.prediction == "none"
    for function in (find_single_peaked_axis, lambda r, n: is_single_peaked(r, n, (0, 1, 2))):
        with pytest.raises(TallyError):
            function([(0, 1)], 3)


# ---------------------------------------------------------------------------
# B. The tie-break order
# ---------------------------------------------------------------------------


def test_tie_order_is_exactly_the_documented_hash_for_every_candidate_count():
    for n in range(2, MAX_CANDIDATES + 1):
        for seed in (b"\x00", b"seed", bytes(range(32)), b"x" * 1000):
            order = tie_order(n, seed)
            assert order == o_tie_order(n, seed) and sorted(order) == list(range(n))
            if n > 2:  # adding a candidate never reorders the others
                assert tuple(c for c in order if c < n - 1) == tie_order(n - 1, seed)
    # Pinned: the same on every machine, today and after any refactoring.
    assert tie_order(5, b"medivote review") == o_tie_order(5, b"medivote review") == PINNED_ORDER
    assert tie_order(6, b"", allow_unseeded=True) == o_tie_order(6, b"")


PINNED_ORDER = o_tie_order(5, b"medivote review")


def chi_square(observed: Sequence[int], expected: float) -> float:
    return sum((count - expected) ** 2 / expected for count in observed)


def test_tie_order_is_uniform_over_all_orders_and_all_places():
    seeds = [b"uniform-%d" % k for k in range(4800)]
    # Every one of the 24 orders of four candidates, 200 expected each.  23 degrees of freedom:
    # a fair source exceeds 58 less than once in 10,000 times; a source with any bias of a few
    # per cent towards one order, or one that never produces an order, is far beyond it.
    counts = {order: 0 for order in itertools.permutations(range(4))}
    for seed in seeds:
        counts[tie_order(4, seed)] += 1
    assert min(counts.values()) > 0 and chi_square(list(counts.values()), 200) < 58
    # 64 candidates: who comes first, who comes last and where candidate 0 stands, 75 expected each
    # (63 degrees of freedom: a fair source exceeds 117 less than once in 10,000 times).
    first, last, place_of_zero = [0] * 64, [0] * 64, [0] * 64
    for seed in seeds:
        order = tie_order(64, seed)
        first[order[0]] += 1
        last[order[-1]] += 1
        place_of_zero[order.index(0)] += 1
    for observed in (first, last, place_of_zero):
        assert chi_square(observed, 75) < 117
    # No candidate index is favoured against another: each of the 6 pairs of 4 is ahead about half the time.
    ahead = {pair: 0 for pair in itertools.combinations(range(4), 2)}
    for seed in seeds:
        order = tie_order(4, seed)
        for i, j in ahead:
            ahead[(i, j)] += order.index(i) < order.index(j)
    assert all(abs(count - 2400) < 150 for count in ahead.values())  # more than four standard deviations


def test_tie_order_of_one_seed_says_nothing_about_a_neighbouring_seed():
    base = hashlib.sha256(b"neighbours").digest()
    same = 0
    trials = 0
    for byte in range(32):
        for bit in range(8):
            flipped = bytearray(base)
            flipped[byte] ^= 1 << bit
            trials += 1
            same += tie_order(4, bytes(flipped)) == tie_order(4, base)
    assert trials == 256 and same < 30  # about 256 / 24 = 11 expected by chance
    assert len({tie_order(8, base[:k]) for k in range(1, 33)}) == 32  # every prefix of a seed is another seed
    assert tie_order(8, b"ab") != tie_order(8, b"a\x00b")


def test_an_empty_or_wrong_seed_is_refused_at_every_entry_point():
    m = [[0, 2, 1], [1, 0, 2], [2, 1, 0]]
    ballots = [(0, 1, 2), (1, 2, 0), (2, 0, 1)]
    calls = [
        lambda **kw: tie_order(3, **kw),
        lambda **kw: irv(ballots, 3, **kw),
        lambda **kw: ranked_pairs(m, **kw),
        lambda **kw: schulze(m, **kw),
        lambda **kw: minimax(m, **kw),
        lambda **kw: copeland(m, **kw),
        lambda **kw: borda(m, **kw),
        lambda **kw: borda_from_rankings(ballots, 3, **kw),
        lambda **kw: compare_rules(3, rankings=ballots, **{"tie_seed": b"", **kw}),
        lambda **kw: tie_report(3, rankings=ballots, **{"tie_seed": b"", **kw}),
        lambda **kw: margin_summary(3, rankings=ballots, **{"tie_seed": b"", **kw}),
        *[lambda rule=rule, **kw: tally(rule, 3, rankings=ballots, **kw) for rule in RULES],
        *[lambda rule=rule, **kw: tally(rule, 3, pairwise=m, **kw) for rule in RULES[2:]],
    ]
    for call in calls:
        with pytest.raises(TallyError, match="seed is empty"):
            call()
        with pytest.raises(TallyError, match="seed is empty"):
            call(tie_seed=b"")
        for wrong in (1, "yes", None, 0):
            with pytest.raises(TallyError):
                call(tie_seed=b"", allow_unseeded=wrong)
        for wrong in ("seed", bytearray(b"seed"), None, 7, [1]):
            with pytest.raises(TallyError):
                call(tie_seed=wrong)
        call(tie_seed=b"", allow_unseeded=True)  # said explicitly, it is allowed
        call(tie_seed=b"\x00")
    assert tie_order(5, b"", allow_unseeded=True) == o_tie_order(5, b"")


# ---------------------------------------------------------------------------
# A. Every sentence of the agreement paragraph, against a recount
# ---------------------------------------------------------------------------

NAMES = ["Q0", "Q1", "Q2", "Q3", "Q4", "Q5"]
N = r"(Q\d)"
USED = r'This election used the rule "[^"]+", which elected (Q\d|nobody)\.$'
SENTENCES = {
    "no_preferences": re.compile(
        r"^There is nothing to compare: no ballot prefers any candidate to another, so there is no "
        r"head-to-head winner and no instant-runoff winner\. " + USED
    ),
    "no_condorcet_winner": re.compile(
        r"^There is no head-to-head winner to compare with: no candidate wins every head-to-head contest\. "
        rf"The instant runoff elects {N}\. " + USED
    ),
    "same": re.compile(
        rf"^Yes, they are the same person\. {N} wins every head-to-head contest and also wins the instant "
        r"runoff\. " + USED
    ),
    "different": re.compile(
        rf"^No, they are different people\. {N} wins every head-to-head contest, but the instant runoff "
        rf"eliminated \1 in round (\d+), with (\d+) votes?, (the fewest|tied for the fewest) of the (\d+) "
        rf"candidates still in the race, and went on to elect {N}\. Yet (\d+) ballots? prefers? \1 to \6 and "
        r"only (\d+) the reverse\. This means the counting rule decides this election: a rule that elects the "
        r"head-to-head winner whenever there is one elects \1, and a plain instant runoff elects \6\. An "
        r"instant runoff looks only at the candidate each ballot currently counts for, so it can eliminate a "
        r"candidate who would beat each of the others one against one\. (.+?) " + USED
    ),
}
SQUEEZE_PROVEN = re.compile(
    rf"^Here every ballot fits one line of the candidates, (Q\d(?: - Q\d)+), and {N} stands between other "
    r"candidates on it: this is what is called a centre squeeze\.$"
)
SQUEEZE_NOT_SHOWN = (
    "When the candidate passed over stands between the others on a line that fits every ballot, this is "
    "called a centre squeeze; the median voter check did not find that here."
)
SQUEEZE_NOT_CHECKED = (
    "When the candidate passed over stands between the others on a line that fits every ballot, this is "
    "called a centre squeeze; that was not checked for this explanation."
)


def agreement_of(explanation: Any) -> str:
    (section,) = [s for s in explanation.to_obj()["sections"] if s["id"] == "agreement"]
    (paragraph,) = section["paragraphs"]
    return paragraph


def check_agreement_paragraph(ballots: Sequence[Ballot], n: int, seed: bytes, rule: str, with_check: bool) -> str:
    names = NAMES[:n]
    result = tally(rule, n, rankings=ballots, tie_seed=seed)
    report = single_peaked_report(n, ballots) if with_check else None
    text = agreement_of(explain(result, names, single_peaked=report))
    order = o_tie_order(n, seed)
    m = o_matrix(ballots, n)
    champion = o_condorcet(m)
    runoff, _, rounds = o_irv(ballots, n, order)
    elected = o_all(rule, ballots, n, order)[0]
    if runoff is None:
        kind = "no_preferences"
    elif champion is None:
        kind = "no_condorcet_winner"
    else:
        kind = "same" if champion == runoff else "different"
    match = SENTENCES[kind].match(text)
    assert match, (kind, text)
    assert match.groups()[-1] == ("nobody" if elected is None else names[elected])
    if kind == "no_condorcet_winner":
        assert match.group(1) == names[runoff]
    if kind == "same":
        assert match.group(1) == names[champion]
    if kind != "different":
        assert "squeeze" not in text
        return kind
    assert champion is not None and runoff is not None
    assert (match.group(1), match.group(6)) == (names[champion], names[runoff])
    (number,) = [k for k, (_, _, out) in enumerate(rounds, start=1) if out == champion]
    counts = rounds[number - 1][0]
    assert int(match.group(2)) == number and int(match.group(3)) == counts[champion] == min(counts.values())
    alone = sum(1 for value in counts.values() if value == counts[champion]) == 1
    assert match.group(4) == ("the fewest" if alone else "tied for the fewest")
    assert int(match.group(5)) == len(counts) >= 3
    preferred = sum(1 for b in ballots if o_prefers(b, champion, runoff))
    against = sum(1 for b in ballots if o_prefers(b, runoff, champion))
    assert (int(match.group(7)), int(match.group(8))) == (preferred, against) and preferred > against
    assert ("ballot prefers" in text) is (preferred == 1)
    # "a candidate who would beat each of the others one against one": true of this candidate, pair by pair.
    for rival in range(n):
        if rival != champion:
            assert sum(o_prefers(b, champion, rival) for b in ballots) > sum(o_prefers(b, rival, champion) for b in ballots)
    # "a rule that elects the head-to-head winner whenever there is one elects X, and a plain instant runoff elects Y"
    assert tally("condorcet_irv", n, rankings=ballots, tie_seed=seed).winner == champion
    assert tally("irv", n, rankings=ballots, tie_seed=seed).winner == runoff
    squeeze = match.group(9)
    if not with_check:
        assert squeeze == SQUEEZE_NOT_CHECKED
        return "different/not checked"
    proven = SQUEEZE_PROVEN.match(squeeze)
    if proven is None:
        assert squeeze == SQUEEZE_NOT_SHOWN
        # Then it really was not shown: some ballot is truncated, or no line fits them all.
        complete = all(len(b) == n for b in ballots)
        assert not complete or not o_single_peaked_by_forbidden_patterns(ballots, n)
        return "different/not shown"
    axis = [names.index(name) for name in proven.group(1).split(" - ")]
    assert sorted(axis) == list(range(n)) and proven.group(2) == names[champion]
    assert all(len(b) == n and o_single_peaked_on(b, axis) for b in ballots)  # every ballot, by the literal definition
    assert 0 < axis.index(champion) < n - 1  # candidates on both sides
    return "different/proven"


def squeeze_profile(rng: random.Random, n: int) -> list[Ballot]:
    """Single-peaked ballots whose middle candidate has few first choices."""
    axis = list(range(n))
    rng.shuffle(axis)
    profile: list[Ballot] = []
    for _ in range(rng.randrange(5, 30)):
        ranking = random_single_peaked_ranking(rng, axis)
        if rng.random() < 0.7:
            while ranking[0] not in (axis[0], axis[-1], axis[1]):
                ranking = random_single_peaked_ranking(rng, axis)
        profile.append(ranking)
    return profile


@pytest.mark.parametrize("n", [3, 4, 5, 6])
def test_every_sentence_of_the_agreement_paragraph_is_true_of_a_recount(n):
    rng = random.Random(2100 + n)
    seen = set()
    for trial in range(260):
        ballots = squeeze_profile(rng, n) if trial % 2 else random_profile(rng, n)
        if trial % 7 == 0 and ballots:
            ballots = ballots + [ballots[0][: rng.randrange(0, n)]]
        rule = RULES[trial % len(RULES)]
        seen.add(check_agreement_paragraph(ballots, n, seed_for(rng), rule, with_check=trial % 3 != 0))
    wanted = {"no_preferences", "no_condorcet_winner", "same", "different/proven", "different/not checked"}
    if n >= 4:
        wanted.add("different/not shown")
    assert wanted <= seen, wanted - seen


def test_the_centre_squeeze_is_named_only_when_the_ballots_prove_it():
    names = ["Left", "Centre", "Right"]
    classic = [(0, 1, 2)] * 4 + [(1, 0, 2)] * 1 + [(1, 2, 0)] * 2 + [(2, 1, 0)] * 4
    result = tally("irv", 3, rankings=classic, tie_seed=b"s")
    assert result.condorcet_winner == 1 and result.irv_winner in (0, 2)  # Left and Right tie in the last round
    proven = agreement_of(explain(result, names, single_peaked=single_peaked_report(3, classic)))
    assert (
        "Here every ballot fits one line of the candidates, Left - Centre - Right, and Centre stands between "
        "other candidates on it: this is what is called a centre squeeze." in proven
    )
    assert SQUEEZE_NOT_CHECKED in agreement_of(explain(result, names)) and "this is what is called" not in agreement_of(
        explain(result, names)
    )
    # A head-to-head winner passed over where no line fits the ballots: A is everybody's second choice, but
    # the supporters of B, C and D agree on nothing else, so A is not "between" anybody.  The name is not claimed.
    stray = [(1, 0, 2, 3)] * 4 + [(2, 0, 3, 1)] * 4 + [(0, 1, 2, 3)] * 3 + [(3, 0, 1, 2)] * 4
    result = tally("irv", 4, rankings=stray, tie_seed=b"s")
    assert result.condorcet_winner == 0 and result.irv_winner != 0
    report = single_peaked_report(4, stray)
    assert not report.single_peaked and not o_axes_by_trying_all(stray, 4)
    text = agreement_of(explain(result, ["A", "B", "C", "D"], single_peaked=report))
    assert SQUEEZE_NOT_SHOWN in text and "this is what is called" not in text
    # A truncated ballot is enough to withhold the name: the check then covers only some of the ballots.
    result = tally("irv", 3, rankings=classic + [(0,)], tie_seed=b"s")
    assert (result.condorcet_winner, result.irv_winner) == (1, 0)
    text = agreement_of(explain(result, names, single_peaked=single_peaked_report(3, classic + [(0,)])))
    assert SQUEEZE_NOT_SHOWN in text and "this is what is called" not in text


def test_a_single_peaked_report_from_other_ballots_is_refused_by_the_explanation():
    classic = [(0, 1, 2)] * 4 + [(1, 0, 2)] * 1 + [(1, 2, 0)] * 2 + [(2, 1, 0)] * 4
    other = [(0, 1, 2)] * 3 + [(1, 0, 2)] * 3 + [(1, 2, 0)] * 2 + [(2, 1, 0)] * 3  # same size, same head-to-head winner
    result = tally("irv", 3, rankings=classic, tie_seed=b"s")
    assert single_peaked_report(3, other).condorcet_winner == result.condorcet_winner
    with pytest.raises(TallyError, match="other ballots"):
        explain(result, ["A", "B", "C"], single_peaked=single_peaked_report(3, other))
    explain(result, ["A", "B", "C"], single_peaked=single_peaked_report(3, classic))


# ---------------------------------------------------------------------------
# A. Other sentences the report prints, and claims the documentation makes
# ---------------------------------------------------------------------------

SEED_WORDS = "the tie-break seed (a value fixed in advance that puts the candidates in one order, used for every tie)"


def section_lines(explanation: Any, ident: str) -> list[str]:
    (section,) = [s for s in explanation.to_obj()["sections"] if s["id"] == ident]
    return [*section["paragraphs"], *section["notes"]]


def test_a_tie_settled_by_earlier_rounds_is_not_described_as_no_tie():
    # Round 1: A 5, B 3, C 2, D 1.  D goes out, C rises to 3 and ties B; C had fewer votes in round 1, so C goes.
    ballots = [(0, 1, 2, 3)] * 5 + [(1, 0, 2, 3)] * 3 + [(2, 1, 0, 3)] * 2 + [(3, 2, 1, 0)]
    for seed in ORDER_SEEDS[4].values():
        result = tally("irv", 4, rankings=ballots, tie_seed=seed)
        assert (result.winner, result.ranking, result.tie_broken) == (1, (1, 0, 2, 3), False)  # the same for every order
        explanation = explain(result, ["A", "B", "C", "D"])
        result_lines = section_lines(explanation, "result")
        assert f"Nothing under this rule was decided by {SEED_WORDS}." in result_lines
        assert not any("No tie" in line for line in result_lines)  # a tie was broken, by the earlier rounds
        assert (
            "Round 2: B and C tied for the fewest votes (3 each). The tie was settled by the votes in earlier "
            "rounds; C was eliminated." in section_lines(explanation, "irv")
        )


def test_the_three_tie_sentences_of_the_result_section_are_true_under_every_order():
    rng = random.Random(41)
    seen = set()
    for _ in range(150):
        n = rng.choice([3, 4])
        ballots = random_profile(rng, n)
        for rule in RULES:
            outcomes = {}
            for order, seed in ORDER_SEEDS[n].items():
                result = tally(rule, n, rankings=ballots, tie_seed=seed)
                if result.winner is None:
                    break
                lines = section_lines(explain(result, NAMES[:n]), "result")
                kind = [
                    key
                    for key, sentence in (
                        ("may", f"An exact tie had to be broken, and that may have decided who won. Ties are broken by {SEED_WORDS}."),
                        ("not winner", f"An exact tie was broken by {SEED_WORDS}. It did not affect who won."),
                        ("nothing", f"Nothing under this rule was decided by {SEED_WORDS}."),
                    )
                    if sentence in lines
                ]
                assert len(kind) == 1
                outcomes[order] = (kind[0], result.winner, result.ranking)
            if not outcomes:
                continue
            kinds = {k for k, _, _ in outcomes.values()}
            seen |= kinds
            if "nothing" in kinds:  # then nothing is: the same winner and order of finish whatever the seed
                assert len({(w, r) for _, w, r in outcomes.values()}) == 1
            if "not winner" in kinds:  # "It did not affect who won."
                assert len({w for _, w, _ in outcomes.values()}) == 1
    assert seen == {"may", "not winner", "nothing"}


def o_transfers(ballots: Sequence[Ballot], n: int, order: Sequence[int]) -> list[tuple[int, int, dict[int, int], int]]:
    """Per elimination: (round, eliminated, where each of that candidate's ballots counts next, exhausted)."""
    _, _, rounds = o_irv(ballots, n, order)
    standing = set(range(n))
    out: list[tuple[int, int, dict[int, int], int]] = []
    for number, (_, _, gone) in enumerate(rounds, start=1):
        if gone is None:
            break
        mine = [b for b in ballots if next((c for c in b if c in standing), None) == gone]
        standing.discard(gone)
        to: dict[int, int] = {}
        exhausted = 0
        for ballot in mine:
            nxt = next((c for c in ballot if c in standing), None)
            if nxt is None:
                exhausted += 1
            else:
                to[nxt] = to.get(nxt, 0) + 1
        out.append((number, gone, to, exhausted))
    return out


def test_every_transfer_the_report_tells_is_where_the_ballots_really_went():
    from medivote.tally import irv_transfers

    rng = random.Random(58)
    told = 0
    for _ in range(200):
        n = rng.randrange(3, 7)
        ballots = random_profile(rng, n)
        seed = seed_for(rng)
        result = tally("irv", n, rankings=ballots, tie_seed=seed)
        slow = o_transfers(ballots, n, o_tie_order(n, seed))
        transfers = irv_transfers(result)
        assert transfers is not None and len(transfers) == len(slow)
        notes = section_lines(explain(result, NAMES[:n]), "irv")
        for move, (number, gone, to, exhausted) in zip(transfers, slow):
            assert (move.round, move.eliminated, move.exhausted) == (number, gone, exhausted)
            assert {c: v for c, v in enumerate(move.to) if v} == to
            assert move.votes == sum(to.values()) + exhausted
            if move.votes == 0:
                assert f"After round {number}, Q{gone} was eliminated with no votes, so no ballot moved." in notes
                continue
            parts = [f"{to[c]} to Q{c}" for c in sorted(to)]
            if exhausted:
                parts.append(f"{exhausted} to nobody (exhausted: nobody still in the race is ranked on them)")
            ballots_word = "1 ballot" if move.votes == 1 else f"{move.votes} ballots"
            assert f"After round {number}, Q{gone} was eliminated and Q{gone}'s {ballots_word} moved: " + "; ".join(parts) + "." in notes
            told += 1
    assert told > 100


def test_what_the_documentation_claims_about_the_default_rule_and_instant_runoff():
    """rules.py: condorcet_irv never elects a candidate who loses to every other head to head, and it elects
    outside the Smith set only with five or more candidates or an exact pairwise tie.  Instant runoff never
    elects a Condorcet loser either (the last round is won head to head)."""
    rng = random.Random(73)
    for _ in range(1500):
        n = rng.choice([3, 3, 4, 4, 5])
        ballots = random_profile(rng, n)
        m = o_matrix(ballots, n)
        result = tally("condorcet_irv", n, rankings=ballots, tie_seed=seed_for(rng))
        if result.winner is None:
            continue
        losers = [i for i in range(n) if all(m[j][i] > m[i][j] for j in range(n) if j != i)]
        assert result.winner not in losers and result.irv_winner not in losers
        exact_tie = any(m[i][j] == m[j][i] for i in range(n) for j in range(i + 1, n))
        if result.winner not in o_smith(m):  # rare here; the documented instance is the next test
            assert n >= 5 or exact_tie


def test_the_median_paragraph_states_the_even_case():
    even = [(0, 1, 2), (2, 1, 0)]  # two voters at the two ends: every pair ties
    report = single_peaked_report(3, even)
    lines = section_lines(explain(tally("schulze", 3, rankings=even, tie_seed=b"e"), ["A", "B", "C"], single_peaked=report), "median")
    assert any("(an even number of voters has two middle voters, and this holds when they share a first choice)" in l for l in lines)
    assert any("their first choices differ: A and C. These two candidates tie each other" in l for l in lines)
    assert "As expected, no candidate wins every head-to-head contest among these ballots." in lines
    assert o_matrix(even, 3)[0][2] == o_matrix(even, 3)[2][0] and o_condorcet(o_matrix(even, 3)) is None


def test_the_documented_election_outside_the_smith_set_against_the_slow_recount():
    """docs 3.2: 21 voters, five candidates, no Condorcet winner; the default rule elects D, outside {A, B, C}."""
    a, b, c, d, e = range(5)
    ballots = [(d, a, b, c, e)] * 7 + [(e, b, c, a, d)] * 8 + [(c, a, b, d, e)] * 3 + [(a, b, c, e, d)] * 2
    ballots += [(b, c, a, d, e)]
    m = o_matrix(ballots, 5)
    assert (m[a][b], m[b][a], m[b][c], m[c][b], m[c][a], m[a][c]) == (12, 9, 18, 3, 12, 9)
    assert all((m[x][d], m[x][e]) == (14, 13) for x in (a, b, c))
    assert o_condorcet(m) is None and sorted(o_smith(m)) == [a, b, c]
    check_profile(ballots, 5, b"docs 3.2")
    result = tally("condorcet_irv", 5, rankings=ballots, tie_seed=b"docs 3.2")
    assert result.winner == d and not result.tie_broken
    for rule in ("ranked_pairs", "schulze", "copeland"):
        assert tally(rule, 5, rankings=ballots, tie_seed=b"docs 3.2").winner in (a, b, c)
