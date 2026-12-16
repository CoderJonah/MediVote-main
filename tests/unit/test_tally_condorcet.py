"""Condorcet winner, Smith set, ranked pairs, Schulze, minimax and Copeland."""

from itertools import combinations, permutations

import pytest

from medivote.errors import TallyError
from medivote.tally import (
    RuleOutcome,
    condorcet_winner,
    copeland,
    minimax,
    pairwise_matrix,
    ranked_pairs,
    schulze,
    smith_set,
    strongest_paths,
    tally,
    tie_order,
)
from medivote.tally.condorcet import count_ranked_pairs

from .test_tally_support import (
    A,
    B,
    C,
    CHATTANOOGA,
    D,
    E,
    KNOXVILLE,
    MEMPHIS,
    NASHVILLE,
    SCHULZE_45,
    SCHULZE_45_PAIRWISE,
    SCHULZE_45_STRENGTHS,
    SEEDS,
    TENNESSEE,
    TENNESSEE_PAIRWISE,
    letters,
    naive_condorcet_winner,
    random_profile,
    reference_tie_order,
    relabel,
    rng_for,
)

CONDORCET_RULES = {"ranked_pairs": ranked_pairs, "schulze": schulze, "minimax": minimax, "copeland": copeland}

# The three-way cycle with one voter each: A>B>C, B>C>A, C>A>B.
CYCLE_3 = [(0, 1, 2), (1, 2, 0), (2, 0, 1)]
CYCLE_3_PAIRWISE = [[0, 2, 1], [1, 0, 2], [2, 1, 0]]

# The "ambiguity resolution" example in the Wikipedia article on ranked pairs
# gives only the majorities: A over B 68%, B over C 72%, C over A 52%.  These
# 100 ballots realise exactly those majorities.
RANKED_PAIRS_CYCLE = [letters("ABC")] * 40 + [letters("BCA")] * 24 + [letters("CAB")] * 28 + [letters("BAC")] * 8

# The example in the Wikipedia article on Copeland's method without a Condorcet
# winner; three of the four kinds of ballot are truncated.
COPELAND_EXAMPLE = [letters("AECDB")] * 31 + [letters("BAE")] * 30 + [letters("CDB")] * 29 + [letters("DAE")] * 10
COPELAND_EXAMPLE_PAIRWISE = [
    [0, 41, 71, 61, 71],
    [59, 0, 30, 30, 59],
    [29, 60, 0, 60, 29],
    [39, 70, 10, 0, 39],
    [0, 41, 71, 61, 0],
]

# 0 and 1 tie with each other and both beat 2.
TOP_TIE = [(0, 1, 2), (1, 0, 2)]


def pair(winner, loser, votes, against, locked):
    return {"against": against, "locked": locked, "loser": loser, "votes": votes, "winner": winner}


# -- Condorcet winner and Smith set ---------------------------------------------


def test_condorcet_winner():
    assert condorcet_winner(TENNESSEE_PAIRWISE) == NASHVILLE
    assert condorcet_winner(SCHULZE_45_PAIRWISE) is None
    assert condorcet_winner(CYCLE_3_PAIRWISE) is None
    assert condorcet_winner(pairwise_matrix(COPELAND_EXAMPLE, 5)) is None
    # A pairwise tie is not a victory.
    assert condorcet_winner([[0, 1], [1, 0]]) is None
    assert condorcet_winner(pairwise_matrix(TOP_TIE, 3)) is None
    assert condorcet_winner([[0, 2], [1, 0]]) == 0
    assert condorcet_winner([[0, 0], [0, 0]]) is None
    # The winner need not be candidate 0 or the first one found to beat somebody.
    assert condorcet_winner(pairwise_matrix([(2, 1, 0)] * 2 + [(1, 2, 0)], 3)) == 2


def brute_force_smith_set(m):
    n = len(m)
    for size in range(1, n + 1):
        for members in combinations(range(n), size):
            if all(m[s][o] > m[o][s] for s in members for o in range(n) if o not in members):
                return members
    raise AssertionError("the full set always qualifies")


def test_smith_set():
    assert smith_set(TENNESSEE_PAIRWISE) == (NASHVILLE,)
    assert smith_set(CYCLE_3_PAIRWISE) == (0, 1, 2)
    assert smith_set(SCHULZE_45_PAIRWISE) == (A, B, C, D, E)
    assert smith_set(pairwise_matrix(TOP_TIE, 3)) == (0, 1)
    assert smith_set([[0, 0, 0]] * 3) == (0, 1, 2)
    # A cycle among 1, 2, 3 that all beat 0.
    cycle_over_loser = [(1, 2, 3, 0), (2, 3, 1, 0), (3, 1, 2, 0)]
    assert smith_set(pairwise_matrix(cycle_over_loser, 4)) == (1, 2, 3)
    rng = rng_for("smith")
    sizes = set()
    for _ in range(400):
        n = rng.randint(2, 6)
        m = pairwise_matrix(random_profile(rng, n, rng.randint(0, 9)), n)
        found = smith_set(m)
        assert found == brute_force_smith_set(m)
        champion = naive_condorcet_winner(m)
        assert (found == (champion,)) == (champion is not None)
        sizes.add(len(found))
    assert sizes >= {1, 2, 3, 4}


# -- ranked pairs ---------------------------------------------------------------


def test_ranked_pairs_tennessee():
    result = ranked_pairs(TENNESSEE_PAIRWISE, b"seed")
    assert isinstance(result, RuleOutcome)
    assert result.winner == NASHVILLE
    assert result.ranking == (NASHVILLE, CHATTANOOGA, KNOXVILLE, MEMPHIS)
    # Three victories share 58 votes and two share 68.  None of them contradict
    # one another, so no tie-break is needed and the seed changes nothing.
    assert result.tie_broken is False
    assert result.details["pairs"] == [
        pair(CHATTANOOGA, KNOXVILLE, 83, 17, True),
        pair(NASHVILLE, CHATTANOOGA, 68, 32, True),
        pair(NASHVILLE, KNOXVILLE, 68, 32, True),
        pair(NASHVILLE, MEMPHIS, 58, 42, True),
        pair(CHATTANOOGA, MEMPHIS, 58, 42, True),
        pair(KNOXVILLE, MEMPHIS, 58, 42, True),
    ]
    assert result.details["smith_set"] == [NASHVILLE] and result.details["strength"] == "winning_votes"
    assert all(ranked_pairs(TENNESSEE_PAIRWISE, seed) == result for seed in SEEDS)


def test_ranked_pairs_cycle_published_majorities():
    m = pairwise_matrix(RANKED_PAIRS_CYCLE, 3)
    assert m == [[0, 68, 48], [32, 0, 72], [52, 28, 0]]
    assert condorcet_winner(m) is None
    result = ranked_pairs(m, b"seed")
    # Lock B>C (72), lock A>B (68), skip C>A (52) because it would close the cycle.
    assert result.details["pairs"] == [pair(B, C, 72, 28, True), pair(A, B, 68, 32, True), pair(C, A, 52, 48, False)]
    assert result.winner == A and result.ranking == (A, B, C) and result.tie_broken is False
    assert all(ranked_pairs(m, seed) == result for seed in SEEDS)


def test_ranked_pairs_schulze_example():
    # Victories by winning votes: B>D 33, E>D 31, A>D 30, C>B 29, D>C 28, E>B 27,
    # A>C 26, B>A 25, C>E 24, E>A 23.  D>C is skipped (C>B>D is locked), B>A is
    # skipped (A>C>B), E>A is skipped (A>C>E).  Locked order: A > C > E > B > D.
    result = ranked_pairs(SCHULZE_45_PAIRWISE, b"seed")
    assert [(p["winner"], p["loser"], p["votes"], p["locked"]) for p in result.details["pairs"]] == [
        (B, D, 33, True),
        (E, D, 31, True),
        (A, D, 30, True),
        (C, B, 29, True),
        (D, C, 28, False),
        (E, B, 27, True),
        (A, C, 26, True),
        (B, A, 25, False),
        (C, E, 24, True),
        (E, A, 23, False),
    ]
    assert result.winner == A and result.ranking == (A, C, E, B, D) and result.tie_broken is False


def test_ranked_pairs_equal_majorities_that_contradict_use_the_tie_order():
    # All three victories have 2 votes and together they form a cycle.
    # Order 0,1,2: take 0>1 (winner 0 first), then 1>2, then 2>0 closes the cycle.
    assert count_ranked_pairs(CYCLE_3_PAIRWISE, (0, 1, 2)).ranking == (0, 1, 2)
    assert count_ranked_pairs(CYCLE_3_PAIRWISE, (0, 1, 2)).details["pairs"] == [
        pair(0, 1, 2, 1, True),
        pair(1, 2, 2, 1, True),
        pair(2, 0, 2, 1, False),
    ]
    # Order 0,2,1: take 0>1, then 2>0 (winner 2 is next), then 1>2 closes the cycle.
    assert count_ranked_pairs(CYCLE_3_PAIRWISE, (0, 2, 1)).ranking == (2, 0, 1)
    assert count_ranked_pairs(CYCLE_3_PAIRWISE, (0, 2, 1)).details["pairs"] == [
        pair(0, 1, 2, 1, True),
        pair(2, 0, 2, 1, True),
        pair(1, 2, 2, 1, False),
    ]
    assert all(count_ranked_pairs(CYCLE_3_PAIRWISE, order).tie_broken for order in permutations(range(3)))
    winners = {ranked_pairs(CYCLE_3_PAIRWISE, bytes([s])).winner for s in range(24)}
    assert winners == {0, 1, 2}


def test_ranked_pairs_four_way_cycle():
    # One voter each: 0>1>2>3, 1>2>3>0, 2>3>0>1, 3>0>1>2.
    ballots = [(0, 1, 2, 3), (1, 2, 3, 0), (2, 3, 0, 1), (3, 0, 1, 2)]
    m = pairwise_matrix(ballots, 4)
    assert m == [[0, 3, 2, 1], [1, 0, 3, 2], [2, 1, 0, 3], [3, 2, 1, 0]]
    # Victories: 0>1, 1>2, 2>3, 3>0, each 3 to 1 (0-2 and 1-3 are tied 2-2).
    # Order 1,3,0,2: winners are taken in that order -> lock 1>2, 3>0, 0>1; 2>3 closes the cycle.
    result = count_ranked_pairs(m, (1, 3, 0, 2))
    assert result.details["pairs"] == [
        pair(1, 2, 3, 1, True),
        pair(3, 0, 3, 1, True),
        pair(0, 1, 3, 1, True),
        pair(2, 3, 3, 1, False),
    ]
    assert result.ranking == (3, 0, 1, 2) and result.tie_broken is True


def test_ranked_pairs_victories_skipped_whatever_the_order_need_no_tie_break():
    m = [[0, 5, 5, 3], [4, 0, 4, 6], [4, 4, 0, 6], [6, 3, 3, 0]]
    # Strongest: 1>3, 2>3 and 3>0 with 6 votes: no contradiction, all locked (1>3>0, 2>3>0).
    # Then 0>1 and 0>2 with 5: each contradicts what is locked, so both are skipped
    # whatever their order.  The tie-break order is needed only because 1 and 2
    # tie pairwise (4-4) and nothing orders them.
    for order in permutations(range(4)):
        result = count_ranked_pairs(m, order)
        assert [(p["winner"], p["loser"], p["locked"]) for p in result.details["pairs"]] == [
            (1, 3, True),
            (2, 3, True),
            (3, 0, True),
            (0, 1, False),
            (0, 2, False),
        ]
        first, second = sorted((1, 2), key=order.index)
        assert result.ranking == (first, second, 3, 0) and result.tie_broken is True


def test_ranked_pairs_loser_order_within_one_winner():
    # 0>1 and 0>2 with 4 votes each, 1>3 and 2>3 with 4 too, and 3>0 with 4:
    # every victory has the same strength and they contradict (0>1>3>0, 0>2>3>0).
    m = [[0, 4, 4, 2], [2, 0, 3, 4], [2, 3, 0, 4], [4, 2, 2, 0]]
    # Order 0,1,2,3.  Winner 0 first, and of its two victories the one over the
    # candidate *latest* in the order: 0>2, then 0>1.  Then winner 1: 1>3.  Then
    # winner 2: 2>3.  Then 3>0, which contradicts 0>1>3 and is skipped.
    result = count_ranked_pairs(m, (0, 1, 2, 3))
    assert [(p["winner"], p["loser"], p["locked"]) for p in result.details["pairs"]] == [
        (0, 2, True),
        (0, 1, True),
        (1, 3, True),
        (2, 3, True),
        (3, 0, False),
    ]
    assert result.ranking == (0, 1, 2, 3) and result.tie_broken is True
    # Order 3,2,1,0.  3>0 first; then winner 2: 2>3; winner 1: 1>3; winner 0: 0>1
    # (1 is later in the order than 2) is skipped (1>3>0), and so is 0>2.
    result = count_ranked_pairs(m, (3, 2, 1, 0))
    assert [(p["winner"], p["loser"], p["locked"]) for p in result.details["pairs"]] == [
        (3, 0, True),
        (2, 3, True),
        (1, 3, True),
        (0, 1, False),
        (0, 2, False),
    ]
    assert result.ranking == (2, 1, 3, 0) and result.tie_broken is True


def slow_ranked_pairs(m, seed):
    """Ranked pairs with depth-first cycle checks.

    Whether the order inside a group of equal victories matters is decided by
    brute force: lock the group in every possible order and see whether the
    locked set is always the same.  Returns (ranking, seed_used) or None when
    a group is too large to try every order.
    """
    n = len(m)
    order = reference_tie_order(n, seed)
    place = {c: i for i, c in enumerate(order)}

    def leads(edges, start, goal):
        stack, seen = [start], set()
        while stack:
            node = stack.pop()
            if node == goal:
                return True
            if node not in seen:
                seen.add(node)
                stack.extend(b for a, b in edges if a == node)
        return False

    def lock_in(edges, sequence):
        edges = set(edges)
        for w, l in sequence:
            if not leads(edges, l, w):
                edges.add((w, l))
        return edges

    victories = [(i, j) for i in range(n) for j in range(n) if m[i][j] > m[j][i]]
    locked = set()
    seed_used = False
    for strength in sorted({m[i][j] for i, j in victories}, reverse=True):
        group = [(i, j) for i, j in victories if m[i][j] == strength]
        if len(group) > 6:
            return None
        outcomes = {frozenset(lock_in(locked, sequence)) for sequence in permutations(group)}
        if len(outcomes) == 1:
            locked = set(next(iter(outcomes)))
        else:
            seed_used = True
            locked = lock_in(locked, sorted(group, key=lambda p: (place[p[0]], -place[p[1]])))
    ranking = []
    while len(ranking) < n:
        left = [c for c in range(n) if c not in ranking]
        top = [c for c in left if not any((o, c) in locked for o in left)]
        seed_used = seed_used or len(top) > 1
        ranking.append(min(top, key=place.get))
    return tuple(ranking), seed_used


def test_ranked_pairs_against_slow_reference():
    rng = rng_for("ranked-pairs")
    checked = seed_ties = 0
    for trial in range(700):
        n = rng.randint(2, 5)
        ballots = random_profile(rng, n, rng.randint(1, 9))
        m = pairwise_matrix(ballots, n)
        seed = SEEDS[trial % len(SEEDS)]
        expected = slow_ranked_pairs(m, seed)
        if expected is None or not any(map(any, m)):
            continue
        result = ranked_pairs(m, seed)
        assert (result.ranking, result.tie_broken) == expected
        assert result.winner == expected[0][0]
        checked += 1
        seed_ties += expected[1]
    assert checked > 500 and 50 < seed_ties < checked


# -- Schulze --------------------------------------------------------------------


def test_schulze_published_example():
    assert pairwise_matrix(SCHULZE_45, 5) == SCHULZE_45_PAIRWISE
    assert strongest_paths(SCHULZE_45_PAIRWISE) == SCHULZE_45_STRENGTHS
    result = schulze(SCHULZE_45_PAIRWISE, b"seed")
    assert result.details["strengths"] == SCHULZE_45_STRENGTHS
    assert result.winner == E and result.ranking == (E, A, C, B, D)
    assert result.details["potential_winners"] == [E]
    assert result.tie_broken is False
    assert all(schulze(SCHULZE_45_PAIRWISE, seed) == result for seed in SEEDS)
    # A few of the published strongest paths, spelled out:
    #   A to B: A-(30)-D-(28)-C-(29)-B, strength 28;  B to A: B-(25)-A, strength 25
    #   A to E: A-(30)-D-(28)-C-(24)-E, strength 24;  E to A: E-(31)-D-(28)-C-(29)-B-(25)-A, strength 25
    p = result.details["strengths"]
    assert (p[A][B], p[B][A], p[A][E], p[E][A]) == (28, 25, 24, 25)


def test_schulze_tennessee():
    result = schulze(TENNESSEE_PAIRWISE, b"seed")
    assert result.winner == NASHVILLE
    assert result.ranking == (NASHVILLE, CHATTANOOGA, KNOXVILLE, MEMPHIS)
    assert result.tie_broken is False
    # With a transitive result the strongest path is the direct victory or nothing.
    assert result.details["strengths"] == [[0, 0, 0, 0], [58, 0, 68, 68], [58, 0, 0, 83], [58, 0, 0, 0]]


def test_schulze_ties():
    # Perfect cycle: every path strength is 2, everyone is a potential winner.
    for seed in SEEDS:
        result = schulze(CYCLE_3_PAIRWISE, seed)
        assert result.details["strengths"] == [[0, 2, 2], [2, 0, 2], [2, 2, 0]]
        assert result.details["potential_winners"] == [0, 1, 2]
        assert result.ranking == tie_order(3, seed) and result.tie_broken is True
    assert {schulze(CYCLE_3_PAIRWISE, bytes([s])).winner for s in range(24)} == {0, 1, 2}
    # 0 and 1 tie at the top; 2 is last whatever the seed.
    for seed in SEEDS:
        order = tie_order(3, seed)
        result = schulze(pairwise_matrix(TOP_TIE, 3), seed)
        assert result.details["potential_winners"] == [0, 1]
        assert result.ranking == (*sorted((0, 1), key=order.index), 2) and result.tie_broken is True


def all_path_strengths(m):
    """Strongest path by enumerating every simple path (n <= 5)."""
    n = len(m)
    p = [[0] * n for _ in range(n)]
    for i in range(n):
        for j in range(n):
            if i == j:
                continue
            others = [c for c in range(n) if c not in (i, j)]
            for length in range(len(others) + 1):
                for middle in permutations(others, length):
                    path = (i, *middle, j)
                    links = [m[a][b] if m[a][b] > m[b][a] else 0 for a, b in zip(path, path[1:])]
                    p[i][j] = max(p[i][j], min(links))
    return p


def slow_schulze(m, seed):
    n = len(m)
    place = {c: i for i, c in enumerate(reference_tie_order(n, seed))}
    p = all_path_strengths(m)
    ranking, seed_used = [], False
    while len(ranking) < n:
        left = [c for c in range(n) if c not in ranking]
        top = [c for c in left if all(p[c][o] >= p[o][c] for o in left)]
        seed_used = seed_used or len(top) > 1
        ranking.append(min(top, key=place.get))
    return p, tuple(ranking), seed_used


def test_schulze_against_path_enumeration():
    assert all_path_strengths(SCHULZE_45_PAIRWISE) == SCHULZE_45_STRENGTHS
    rng = rng_for("schulze")
    seed_ties = checked = 0
    for trial in range(500):
        n = rng.randint(2, 5)
        m = pairwise_matrix(random_profile(rng, n, rng.randint(1, 9)), n)
        if not any(map(any, m)):
            continue
        seed = SEEDS[trial % len(SEEDS)]
        p, ranking, seed_used = slow_schulze(m, seed)
        result = schulze(m, seed)
        assert strongest_paths(m) == p
        assert (result.ranking, result.tie_broken, result.winner) == (ranking, seed_used, ranking[0])
        seed_ties += seed_used
        checked += 1
    assert checked > 400 and 50 < seed_ties < checked


def test_schulze_relation_is_a_strict_partial_order():
    rng = rng_for("schulze-order")
    for _ in range(200):
        n = rng.randint(3, 8)
        m = pairwise_matrix(random_profile(rng, n, rng.randint(1, 15)), n)
        p = strongest_paths(m)
        better = [[p[i][j] > p[j][i] for j in range(n)] for i in range(n)]
        for i, j, k in permutations(range(n), 3):
            assert not (better[i][j] and better[j][k]) or better[i][k]


# -- minimax --------------------------------------------------------------------


def test_minimax_worked_examples():
    result = minimax(TENNESSEE_PAIRWISE, b"seed")
    # Worst defeats: Memphis 58, Nashville none, Chattanooga 68, Knoxville 83.
    assert result.details["scores"] == [58, 0, 68, 83]
    assert result.winner == NASHVILLE and result.ranking == (NASHVILLE, MEMPHIS, CHATTANOOGA, KNOXVILLE)
    assert result.details["leaders"] == [NASHVILLE] and result.tie_broken is False

    result = minimax(SCHULZE_45_PAIRWISE, b"seed")
    # A loses to B (25) and E (23); B to C (29), E (27); C to A (26), D (28);
    # D to A (30), B (33), E (31); E only to C (24).
    assert result.details["scores"] == [25, 29, 28, 33, 24]
    assert result.winner == E and result.ranking == (E, A, C, B, D) and result.tie_broken is False

    result = minimax(COPELAND_EXAMPLE_PAIRWISE, b"seed")
    assert result.details["scores"] == [59, 70, 71, 61, 71]
    assert result.winner == A and result.ranking[:3] == (A, D, B)
    assert result.tie_broken is True  # C and E share the worst score; only their order is seeded
    assert result.details["leaders"] == [A]
    order = tie_order(5, b"seed")
    assert result.ranking[3:] == tuple(sorted((C, E), key=order.index))


def test_minimax_uses_winning_votes_not_margins_or_all_opposition():
    # A cycle: 1 beats 0 by 4 to 2, 0 beats 2 by 5 to 4, 2 beats 1 by 6 to 3.
    ballots = [(2,)] * 3 + [(0, 2, 1)] * 2 + [(1, 0, 2)] * 3 + [(2, 1, 0)]
    m = pairwise_matrix(ballots, 3)
    assert m == [[0, 2, 5], [4, 0, 3], [4, 6, 0]]
    # Worst defeats in winning votes: 4, 6, 5 -> candidate 0.
    # (By margin they would be 2, 3, 1 and candidate 2 would win.)
    result = minimax(m, b"seed")
    assert result.details["scores"] == [4, 6, 5]
    assert result.winner == 0 and result.ranking == (0, 2, 1) and result.tie_broken is False

    # 0 and 1 tie 4-4, 2 beats 0 by 4 to 3, 1 beats 2 by 3 to 2.
    ballots = [(0,)] * 3 + [(1,)] + [(1, 2, 0)] * 2 + [(2, 0, 1)] + [(2, 1, 0)]
    m = pairwise_matrix(ballots, 3)
    assert m == [[0, 4, 3], [4, 0, 3], [4, 2, 0]]
    # Candidate 1 is never beaten, so its score is 0: the four ballots that
    # prefer 0 to it do not count against it, because that pairing is a tie.
    # (Counting all opposition would give 4, 4, 3 and elect candidate 2.)
    result = minimax(m, b"seed")
    assert result.details["scores"] == [4, 0, 3]
    assert result.winner == 1 and result.ranking == (1, 2, 0) and result.tie_broken is False


def test_minimax_ties():
    for seed in SEEDS:
        order = tie_order(3, seed)
        result = minimax(CYCLE_3_PAIRWISE, seed)
        assert result.details["scores"] == [2, 2, 2] and result.details["leaders"] == [0, 1, 2]
        assert result.ranking == order and result.tie_broken is True
        result = minimax(pairwise_matrix(TOP_TIE, 3), seed)
        assert result.details["scores"] == [0, 0, 2] and result.details["leaders"] == [0, 1]
        assert result.ranking == (*sorted((0, 1), key=order.index), 2) and result.tie_broken is True
    assert {minimax(CYCLE_3_PAIRWISE, bytes([s])).winner for s in range(24)} == {0, 1, 2}


# -- Copeland -------------------------------------------------------------------


def test_copeland_worked_examples():
    result = copeland(TENNESSEE_PAIRWISE, b"seed")
    assert result.details["wins"] == [0, 3, 2, 1] and result.details["losses"] == [3, 0, 1, 2]
    assert result.details["ties"] == [0, 0, 0, 0] and result.details["scores"] == [-3, 3, 1, -1]
    assert result.winner == NASHVILLE and result.ranking == (NASHVILLE, CHATTANOOGA, KNOXVILLE, MEMPHIS)
    assert result.tie_broken is False

    assert pairwise_matrix(COPELAND_EXAMPLE, 5) == COPELAND_EXAMPLE_PAIRWISE
    result = copeland(COPELAND_EXAMPLE_PAIRWISE, b"seed")
    # A beats C, D, E and loses to B: 3 wins, 1 loss.  B, C and E: 2 and 2.  D: 1 and 3.
    assert result.details["wins"] == [3, 2, 2, 1, 2] and result.details["losses"] == [1, 2, 2, 3, 2]
    assert result.details["scores"] == [2, 0, 0, -2, 0]
    assert result.winner == A and result.details["leaders"] == [A]
    order = tie_order(5, b"seed")
    assert result.ranking == (A, *sorted((B, C, E), key=order.index), D)
    assert result.tie_broken is True  # for the order of B, C and E only

    result = copeland(SCHULZE_45_PAIRWISE, b"seed")
    assert result.details["scores"] == [0, 0, 0, -2, 2] and result.winner == E


def test_copeland_pairwise_ties_count_for_neither():
    result = copeland(pairwise_matrix(TOP_TIE, 3), b"seed")
    assert result.details["wins"] == [1, 1, 0] and result.details["losses"] == [0, 0, 2]
    assert result.details["ties"] == [1, 1, 0] and result.details["scores"] == [1, 1, -2]
    assert result.details["leaders"] == [0, 1] and result.tie_broken is True
    for seed in SEEDS:
        assert copeland(CYCLE_3_PAIRWISE, seed).ranking == tie_order(3, seed)
    assert {copeland(CYCLE_3_PAIRWISE, bytes([s])).winner for s in range(24)} == {0, 1, 2}


# -- all four -------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(CONDORCET_RULES))
def test_no_preferences_no_winner(name):
    rule = CONDORCET_RULES[name]
    for n in (2, 3, 5):
        zero = [[0] * n for _ in range(n)]
        for seed in SEEDS:
            result = rule(zero, seed)
            assert result.winner is None and result.ranking == () and result.tie_broken is False
            assert result.details["smith_set"] == list(range(n))


@pytest.mark.parametrize("name", sorted(CONDORCET_RULES))
def test_rules_validate_their_matrix_and_seed(name):
    rule = CONDORCET_RULES[name]
    for bad in (None, "abc", [[0, 1], [1]], [[0, -1], [0, 0]], [[1, 0], [0, 0]], [[0, 5, 0], [0, 0, 5], [5, 0, 0]], [[0]]):
        with pytest.raises(TallyError):
            rule(bad, b"seed")
    with pytest.raises(TallyError):
        rule(TENNESSEE_PAIRWISE, "seed")
    assert rule(tuple(map(tuple, TENNESSEE_PAIRWISE)), b"seed") == rule(TENNESSEE_PAIRWISE, b"seed")
    for function in (condorcet_winner, smith_set):
        for bad in (None, "abc", [[0, 1], [1]], [[0, 5, 0], [0, 0, 5], [5, 0, 0]], [[0]]):
            with pytest.raises(TallyError):
                function(bad)


def test_condorcet_consistency_and_smith_efficiency_on_random_profiles():
    rng = rng_for("condorcet-consistency")
    with_winner = without_winner = 0
    for trial in range(1200):
        n = rng.randint(2, 7)
        ballots = random_profile(rng, n, rng.randint(1, 21), truncate=trial % 2 == 0)
        m = pairwise_matrix(ballots, n)
        if not any(map(any, m)):
            continue
        seed = SEEDS[trial % len(SEEDS)]
        champion = naive_condorcet_winner(m)
        top_cycle = brute_force_smith_set(m) if n <= 6 else smith_set(m)
        assert condorcet_winner(m) == champion
        for name, rule in CONDORCET_RULES.items():
            result = rule(m, seed)
            assert sorted(result.ranking) == list(range(n)) and result.ranking[0] == result.winner
            if champion is not None:
                assert result.winner == champion, name
            if name != "minimax":  # minimax can elect outside the Smith set; the others cannot
                assert result.winner in top_cycle, name
            assert result.details["smith_set"] == list(top_cycle)
            # The same answer through the entry point, from the matrix and from the ballots.
            via_matrix = tally(name, n, pairwise=m, tie_seed=seed)
            via_ballots = tally(name, n, rankings=ballots, tie_seed=seed)
            for full in (via_matrix, via_ballots):
                assert (full.winner, full.ranking, full.tie_broken) == (result.winner, result.ranking, result.tie_broken)
                assert full.condorcet_winner == champion
        default = tally("condorcet_irv", n, rankings=ballots, tie_seed=seed)
        if champion is not None:
            assert default.winner == champion and default.details["method"] == "condorcet"
            with_winner += 1
        else:
            assert default.winner == default.irv_winner and default.details["method"] == "irv"
            without_winner += 1
    assert with_winner > 200 and without_winner > 100  # both branches were really exercised


def test_results_do_not_depend_on_candidate_numbering_or_seed_unless_tie_broken():
    rng = rng_for("neutrality")
    clean = 0
    for trial in range(500):
        n = rng.randint(2, 6)
        ballots = random_profile(rng, n, rng.randint(1, 30), truncate=trial % 3 == 0)
        m = pairwise_matrix(ballots, n)
        if not any(map(any, m)):
            continue
        mapping = list(range(n))
        rng.shuffle(mapping)
        renamed = pairwise_matrix(relabel(ballots, mapping), n)
        seed = SEEDS[trial % len(SEEDS)]
        for name, rule in CONDORCET_RULES.items():
            result = rule(m, seed)
            others = [rule(m, other) for other in SEEDS]
            if result.tie_broken:
                assert all(other.tie_broken for other in others), name
                continue
            clean += 1
            # No tie was broken: the seed is irrelevant ...
            assert all(other == result for other in others), name
            # ... and renaming the candidates renames the result and nothing else.
            moved = rule(renamed, seed)
            assert moved.tie_broken is False
            assert moved.ranking == tuple(mapping[c] for c in result.ranking), name
    assert clean > 400


def test_minimax_can_leave_the_smith_set_but_the_others_cannot():
    # Nine voters.  0, 1 and 2 beat one another in a cycle 6 to 3, and each beats
    # 3 only 5 to 4.  So 3 loses to everybody, yet has the smallest worst defeat.
    ballots = (
        [(3, 0, 1, 2)] * 2 + [(0, 1, 2, 3)]
        + [(3, 1, 2, 0)] + [(1, 2, 0, 3)] * 2
        + [(3, 2, 0, 1)] + [(2, 0, 1, 3)] * 2
    )
    m = pairwise_matrix(ballots, 4)
    assert m == [[0, 6, 3, 5], [3, 0, 6, 5], [6, 3, 0, 5], [4, 4, 4, 0]]
    assert smith_set(m) == (0, 1, 2)
    assert minimax(m, b"seed").details["scores"] == [6, 6, 6, 5]
    assert minimax(m, b"seed").winner == 3
    for name in ("ranked_pairs", "schulze", "copeland"):
        for seed in SEEDS:
            result = CONDORCET_RULES[name](m, seed)
            assert result.winner in (0, 1, 2) and result.ranking[3] == 3
