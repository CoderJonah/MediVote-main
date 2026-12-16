"""Rankings, the pairwise matrix and the tie-break order."""

import pytest

from medivote.errors import TallyError
from medivote.tally import (
    MAX_BALLOTS,
    MAX_CANDIDATES,
    MIN_CANDIDATES,
    group_rankings,
    is_complete,
    normalise_rankings,
    pairwise_ballots,
    pairwise_matrix,
    tally,
    tie_order,
    validate_pairwise,
    validate_ranking,
)
from medivote.tally.ties import linear_extension, positions, rank_by_score

from .test_tally_support import (
    SCHULZE_45,
    SCHULZE_45_PAIRWISE,
    SEEDS,
    TENNESSEE,
    TENNESSEE_PAIRWISE,
    naive_pairwise,
    random_profile,
    reference_tie_order,
    rng_for,
)

# -- rankings -------------------------------------------------------------------


def test_validate_ranking_accepts_full_truncated_and_blank():
    assert validate_ranking([2, 0, 1], 3) == (2, 0, 1)
    assert validate_ranking((1,), 3) == (1,)
    assert validate_ranking([], 3) == ()
    assert isinstance(validate_ranking([0, 1], 2), tuple)
    assert validate_ranking(list(range(63, -1, -1)), 64) == tuple(range(63, -1, -1))
    assert is_complete((2, 0, 1), 3) and not is_complete((2, 0), 3)


@pytest.mark.parametrize(
    "bad",
    [
        (0, 0),  # duplicate
        (0, 1, 0),
        (3,),  # out of range
        (-1,),
        (0, 1, 2, 3),  # longer than the candidate list
        (True, 0),  # bool is not an int
        (False,),
        ("0",),
        (0.0,),
        (None,),
        ((0,),),
        "01",  # a string is not a ranking
        b"\x00\x01",  # neither are bytes, although they iterate as ints
        {0, 1},
        {0: 1},
        None,
        7,
        iter([0, 1]),
    ],
)
def test_validate_ranking_rejects(bad):
    with pytest.raises(TallyError):
        validate_ranking(bad, 3)
    with pytest.raises(TallyError):
        pairwise_matrix([bad], 3)
    with pytest.raises(TallyError):
        tally("irv", 3, rankings=[(0, 1, 2), bad], tie_seed=b"seed")


@pytest.mark.parametrize("bad_n", [0, 1, 65, -3, True, "3", 3.0, None])
def test_candidate_count_limits(bad_n):
    with pytest.raises(TallyError):
        validate_ranking((), bad_n)
    with pytest.raises(TallyError):
        normalise_rankings([], bad_n)
    with pytest.raises(TallyError):
        pairwise_matrix([], bad_n)
    with pytest.raises(TallyError):
        tie_order(bad_n, b"seed")
    with pytest.raises(TallyError):
        tally("borda", bad_n, rankings=[], tie_seed=b"seed")
    with pytest.raises(TallyError):
        validate_pairwise([[0, 0], [0, 0]], bad_n)


def test_candidate_count_bounds_are_inclusive():
    assert validate_ranking((1, 0), 2) == (1, 0)
    assert validate_ranking((63,), 64) == (63,)
    assert len(tie_order(64, b"x")) == 64


@pytest.mark.parametrize("bad", ["ab", b"ab", {(0, 1)}, None, 5, (r for r in [(0, 1)]), {(0, 1): 2}])
def test_rankings_container_must_be_a_list_or_tuple(bad):
    with pytest.raises(TallyError):
        normalise_rankings(bad, 2)
    with pytest.raises(TallyError):
        tally("irv", 2, rankings=bad, tie_seed=b"seed")


def test_normalise_and_group():
    ballots = normalise_rankings([[1, 0], (0,), [], [1, 0], (0,), [1, 0]], 2)
    assert ballots == [(1, 0), (0,), (), (1, 0), (0,), (1, 0)]
    assert group_rankings(ballots) == [((), 1), ((0,), 2), ((1, 0), 3)]
    assert group_rankings(list(reversed(ballots))) == group_rankings(ballots)


# -- pairwise matrix ------------------------------------------------------------


def test_pairwise_published_examples():
    assert pairwise_matrix(TENNESSEE, 4) == TENNESSEE_PAIRWISE
    assert pairwise_matrix(SCHULZE_45, 5) == SCHULZE_45_PAIRWISE


def test_pairwise_truncated_and_blank_ballots():
    # A ranked candidate beats every unranked one; unranked candidates are tied with each other.
    assert pairwise_matrix([(0,)], 3) == [[0, 1, 1], [0, 0, 0], [0, 0, 0]]
    assert pairwise_matrix([(2, 0)], 3) == [[0, 1, 0], [0, 0, 0], [1, 1, 0]]
    assert pairwise_matrix([(), ()], 3) == [[0, 0, 0]] * 3
    assert pairwise_matrix([], 3) == [[0, 0, 0]] * 3
    # Ranking all but one candidate says the same as ranking them all.
    assert pairwise_matrix([(1, 2)], 3) == pairwise_matrix([(1, 2, 0)], 3)
    mixed = [(0, 1, 2), (1,), (), (2, 1)]
    assert pairwise_matrix(mixed, 3) == [[0, 1, 1], [2, 0, 2], [1, 1, 0]]
    assert pairwise_ballots(pairwise_matrix(mixed, 3)) == 3  # the blank ballot leaves no trace


def test_pairwise_matches_the_definition_on_random_profiles():
    rng = rng_for("pairwise")
    for _ in range(300):
        n = rng.randint(2, 7)
        ballots = random_profile(rng, n, rng.randint(0, 12))
        m = pairwise_matrix(ballots, n)
        assert m == naive_pairwise(ballots, n)
        shuffled = ballots[:]
        rng.shuffle(shuffled)
        assert pairwise_matrix(shuffled, n) == m
        assert all(m[i][i] == 0 for i in range(n))
        assert validate_pairwise(m, n) == tuple(map(tuple, m))
        assert validate_pairwise(m, n, total=len(ballots)) == tuple(map(tuple, m))
        assert pairwise_ballots(m) <= len(ballots)
        if all(len(b) == n for b in ballots):
            assert pairwise_ballots(m) == len(ballots)
            assert all(m[i][j] + m[j][i] == len(ballots) for i in range(n) for j in range(n) if i != j)


def test_pairwise_matrix_result_is_fresh_lists():
    m = pairwise_matrix([(0, 1)], 2)
    m[0][1] = 99
    assert pairwise_matrix([(0, 1)], 2) == [[0, 1], [0, 0]]


def test_validate_pairwise_returns_tuples_and_takes_lists_or_tuples():
    assert validate_pairwise([[0, 3], [2, 0]], 2) == ((0, 3), (2, 0))
    assert validate_pairwise(((0, 3), (2, 0)), 2, total=5) == ((0, 3), (2, 0))
    assert validate_pairwise([[0, 3], [2, 0]], 2, total=6) == ((0, 3), (2, 0))  # truncated ballots allowed
    assert validate_pairwise([[0, MAX_BALLOTS], [0, 0]], 2) == ((0, MAX_BALLOTS), (0, 0))


@pytest.mark.parametrize(
    "matrix",
    [
        None,
        "ab",
        [[0, 1]],  # too few rows
        [[0, 1], [1, 0], [0, 0]],  # too many rows
        [[0, 1, 0], [1, 0, 0]],  # rows too long
        [[0], [1]],  # rows too short
        [[0, 1], "ab"],
        [[0, 1], None],
        [[0, -1], [1, 0]],  # negative
        [[0, 1.0], [1, 0]],  # float
        [[0, True], [1, 0]],  # bool
        [[0, "1"], [1, 0]],
        [[0, None], [1, 0]],
        [[1, 1], [1, 0]],  # diagonal
        [[0, 1], [1, 2]],
        [[0, MAX_BALLOTS + 1], [0, 0]],  # out of range
        [[0, MAX_BALLOTS], [1, 0]],  # pair total out of range
    ],
)
def test_validate_pairwise_rejects_malformed(matrix):
    with pytest.raises(TallyError):
        validate_pairwise(matrix, 2)
    with pytest.raises(TallyError):
        tally("borda", 2, pairwise=matrix, tie_seed=b"seed")


@pytest.mark.parametrize("total", [4, 0, -1, True, 5.0, "5", MAX_BALLOTS + 1])
def test_validate_pairwise_checks_the_total(total):
    with pytest.raises(TallyError):
        validate_pairwise([[0, 3], [2, 0]], 2, total=total)


def test_limits_are_the_documented_ones():
    # Every node must enforce the same limits, and the largest number a result
    # can contain (a Borda score) must stay inside what canonical JSON carries.
    assert (MIN_CANDIDATES, MAX_CANDIDATES, MAX_BALLOTS) == (2, 64, 2**40)
    assert (MAX_CANDIDATES - 1) * MAX_BALLOTS <= 2**53 - 1


def test_validate_pairwise_total_edge():
    with pytest.raises(TallyError):
        validate_pairwise([[0, 1], [0, 0]], 2, total=True)  # True is not "one ballot"
    assert validate_pairwise([[0, 1], [0, 0]], 2, total=1)
    assert validate_pairwise([[0, 3], [2, 0]], 2, total=5)
    assert validate_pairwise([[0, 0], [0, 0]], 2, total=0) == ((0, 0), (0, 0))


def test_validate_pairwise_rejects_impossible_triangles():
    # One ballot ordering three candidates adds 2 to one way round and 1 to the other.
    assert validate_pairwise(pairwise_matrix([(0, 1, 2)], 3), 3)
    assert validate_pairwise(pairwise_matrix([(2, 1, 0)], 3), 3)
    # "Everybody prefers 0 to 1, 1 to 2 and 2 to 0" cannot come from rankings.
    for cycle in ([[0, 5, 0], [0, 0, 5], [5, 0, 0]], [[0, 0, 5], [5, 0, 0], [0, 5, 0]]):
        with pytest.raises(TallyError):
            validate_pairwise(cycle, 3)
        with pytest.raises(TallyError):
            tally("schulze", 3, pairwise=cycle, tie_seed=b"seed")
    # Just over two to one, in either direction.
    with pytest.raises(TallyError):
        validate_pairwise([[0, 3, 1], [0, 0, 2], [0, 1, 0]], 3)  # 0>1>2>0: 3+2+0=5, reverse 0+1+1=2
    with pytest.raises(TallyError):
        validate_pairwise([[0, 0, 0], [3, 0, 1], [1, 2, 0]], 3)  # the mirror image
    # Exactly two to one is fine.
    assert validate_pairwise([[0, 3, 1], [0, 0, 1], [0, 1, 0]], 3)  # 3+1+0=4, reverse 0+1+1=2
    # The condition is checked for every triple, not just those with candidate 0.
    # Here 1, 2 and 3 are all unanimously preferred to 0, and every triple with
    # 0 in it is exactly two to one; only the unanimous cycle 1>2>3>1 is impossible.
    bad_last = [[0, 0, 0, 0], [3, 0, 3, 0], [3, 0, 0, 3], [3, 3, 0, 0]]
    with pytest.raises(TallyError):
        validate_pairwise(bad_last, 4)
    for hide in range(1, 4):  # leave any one of the three out and what remains is fine
        keep = [c for c in range(4) if c != hide]
        assert validate_pairwise([[bad_last[i][j] for j in keep] for i in keep], 3)
    # The honest version of the same picture: a real two-to-one cycle among 1, 2 and 3.
    honest = pairwise_matrix([(1, 2, 3, 0), (2, 3, 1, 0), (3, 1, 2, 0)], 4)
    assert honest == [[0, 0, 0, 0], [3, 0, 2, 1], [3, 1, 0, 2], [3, 2, 1, 0]]
    assert validate_pairwise(honest, 4)


def test_pairwise_ballots():
    assert pairwise_ballots(TENNESSEE_PAIRWISE) == 100
    assert pairwise_ballots([[0, 0], [0, 0]]) == 0
    assert pairwise_ballots([[0, 2, 0], [1, 0, 0], [5, 0, 0]]) == 5


# -- tie-break order ------------------------------------------------------------


def test_tie_order_known_answers():
    # Pinned: this order is part of consensus and must never change silently.
    # (The empty seed has to be asked for by name: see test_tally_review.py.)
    assert tie_order(5, b"", allow_unseeded=True) == (0, 1, 2, 3, 4)
    assert tie_order(8, b"", allow_unseeded=True) == (0, 7, 1, 2, 3, 5, 6, 4)
    assert tie_order(5, b"seed") == (4, 2, 0, 1, 3)
    assert tie_order(8, b"seed") == (5, 4, 6, 2, 0, 7, 1, 3)
    assert tie_order(5, b"\x00") == (3, 1, 4, 0, 2)
    assert tie_order(2, allow_unseeded=True) == tie_order(2, b"", allow_unseeded=True)


def test_tie_order_matches_the_documented_formula():
    for seed in SEEDS:
        for n in (2, 3, 5, 17, 64):
            order = tie_order(n, seed)
            assert order == reference_tie_order(n, seed)
            assert sorted(order) == list(range(n))
            assert tie_order(n, seed) == order  # deterministic


def test_tie_order_depends_on_the_seed_and_not_on_n():
    assert len({tie_order(6, seed) for seed in SEEDS}) == len(SEEDS)
    # b"" and b"\x00" are different seeds (the seed is length-prefixed in the hash).
    assert tie_order(6, b"", allow_unseeded=True) != tie_order(6, b"\x00") != tie_order(6, b"\x00\x00")
    # Adding candidates never reorders the existing ones.
    for seed in SEEDS:
        big = tie_order(64, seed)
        for n in (2, 5, 33):
            assert tuple(c for c in big if c < n) == tie_order(n, seed)
    # Every candidate comes first for some seed: the order is not biased towards low indices.
    assert {tie_order(4, bytes([s]))[0] for s in range(64)} == {0, 1, 2, 3}


@pytest.mark.parametrize("seed", ["seed", None, 0, bytearray(b"seed"), memoryview(b"seed"), ["s"]])
def test_tie_seed_must_be_bytes(seed):
    with pytest.raises(TallyError):
        tie_order(3, seed)
    with pytest.raises(TallyError):
        tally("irv", 3, rankings=[(0, 1, 2)], tie_seed=seed)
    with pytest.raises(TallyError):
        tally("borda", 3, pairwise=[[0, 1, 1], [0, 0, 1], [0, 0, 0]], tie_seed=seed)


def test_positions_and_rank_by_score():
    order = (2, 0, 3, 1)
    assert positions(order) == [1, 3, 0, 2]
    # Highest first; 0 and 3 tie and candidate 0 is earlier in the order.
    assert rank_by_score([5, 9, 1, 5], order, highest_first=True) == ((1, 0, 3, 2), True, [1])
    # Lowest first; the tie is now for first place and 2 precedes 0 in the order.
    assert rank_by_score([1, 9, 1, 5], order, highest_first=False) == ((2, 0, 3, 1), True, [0, 2])
    assert rank_by_score([4, 3, 2, 1], order, highest_first=True) == ((0, 1, 2, 3), False, [0])
    assert rank_by_score([4, 3, 2, 1], order, highest_first=False) == ((3, 2, 1, 0), False, [3])


def test_linear_extension():
    order = (2, 0, 3, 1)

    def relation(pairs, n=4):
        return [[(i, j) in pairs for j in range(n)] for i in range(n)]

    # A chain fixes everything.
    assert linear_extension(relation({(1, 3), (3, 0), (0, 2), (1, 0), (1, 2), (3, 2)}), order) == ((1, 3, 0, 2), False)
    # Nothing fixed: the tie-break order itself.
    assert linear_extension(relation(set()), order) == (order, True)
    # 1 beats 2 only: 0 and 3 are free, 2 must wait for 1.
    assert linear_extension(relation({(1, 2)}), order) == ((0, 3, 1, 2), True)
    # A cycle is a programming error, not a result.
    with pytest.raises(TallyError):
        linear_extension(relation({(0, 1), (1, 2), (2, 0)}), order)
