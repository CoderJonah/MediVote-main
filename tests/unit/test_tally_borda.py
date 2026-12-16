"""The Borda count, from rankings and from the pairwise matrix."""

import pytest

from medivote.errors import TallyError
from medivote.tally import (
    borda,
    borda_from_rankings,
    borda_scores,
    borda_scores_from_pairwise,
    pairwise_matrix,
    tally,
    tie_order,
)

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
    SEEDS,
    TENNESSEE,
    TENNESSEE_PAIRWISE,
    letters,
    random_profile,
    rng_for,
)


def test_tennessee():
    # Memphis 42*3; Nashville 42*2 + 26*3 + 15 + 17; Chattanooga 42 + 26*2 + 15*3 + 17*2;
    # Knoxville 26 + 15*2 + 17*3.  (Wikipedia scores 4-3-2-1, i.e. these plus 100 each.)
    assert borda_scores(TENNESSEE, 4) == [126, 194, 173, 107]
    assert borda_scores_from_pairwise(TENNESSEE_PAIRWISE) == [126, 194, 173, 107]
    for result in (borda(TENNESSEE_PAIRWISE, b"seed"), borda_from_rankings(TENNESSEE, 4, b"seed")):
        assert result.winner == NASHVILLE
        assert result.ranking == (NASHVILLE, CHATTANOOGA, MEMPHIS, KNOXVILLE)
        assert result.details == {"leaders": [NASHVILLE], "scores": [126, 194, 173, 107], "winner_tie_broken": False}
        assert result.tie_broken is False


def test_schulze_example():
    assert borda_scores(SCHULZE_45, 5) == [98, 92, 89, 69, 102]
    assert sum(borda_scores(SCHULZE_45, 5)) == 45 * 10  # each complete ballot hands out 4+3+2+1+0
    result = borda(SCHULZE_45_PAIRWISE, b"seed")
    assert result.winner == E and result.ranking == (E, A, B, C, D) and result.tie_broken is False


def test_truncated_ballots_give_unranked_candidates_nothing():
    # One ballot naming only candidate 0 out of four: 3 points to 0 and none to
    # the others (not one each, as sharing the leftover points would give, and
    # not 1 point to candidate 0, as the modified Borda count would).
    assert borda_scores([(0,)], 4) == [3, 0, 0, 0]
    assert borda_scores([(2, 0)], 4) == [2, 0, 3, 0]
    assert borda_scores([()], 4) == [0, 0, 0, 0]
    mixed = [(0, 1, 2), (1,), (), (2, 1)]
    assert borda_scores(mixed, 3) == [2, 4, 2]
    assert borda_scores_from_pairwise(pairwise_matrix(mixed, 3)) == [2, 4, 2]
    # The truncated example from the Copeland tests.
    ballots = [letters("AECDB")] * 31 + [letters("BAE")] * 30 + [letters("CDB")] * 29 + [letters("DAE")] * 10
    assert borda_scores(ballots, 5) == [244, 178, 178, 158, 173]
    order = tie_order(5, b"seed")
    result = borda_from_rankings(ballots, 5, b"seed")
    assert result.winner == A and result.details["leaders"] == [A]
    assert result.ranking == (A, *sorted((B, C), key=order.index), E, D)
    assert result.tie_broken is True  # B and C share 178; only their order is seeded ...
    assert result.details["winner_tie_broken"] is False  # ... so the winner does not depend on it


def test_rankings_and_row_sums_always_agree():
    rng = rng_for("borda")
    for trial in range(400):
        n = rng.randint(2, 7)
        ballots = random_profile(rng, n, rng.randint(0, 15))
        seed = SEEDS[trial % len(SEEDS)]
        m = pairwise_matrix(ballots, n)
        assert borda_scores(ballots, n) == borda_scores_from_pairwise(m)
        assert borda_from_rankings(ballots, n, seed) == borda(m, seed)
        full = tally("borda", n, rankings=ballots, tie_seed=seed)
        result = borda(m, seed)
        assert (full.winner, full.ranking, full.tie_broken) == (result.winner, result.ranking, result.tie_broken)
        assert full.details["scores"] == borda_scores(ballots, n)
        if all(len(b) == n for b in ballots):
            assert sum(borda_scores(ballots, n)) == len(ballots) * n * (n - 1) // 2
        shuffled = ballots[:]
        rng.shuffle(shuffled)
        assert borda_scores(shuffled, n) == borda_scores(ballots, n)


def test_ties_use_the_seed():
    winners = set()
    for seed in SEEDS + [bytes([s]) for s in range(16)]:
        order = tie_order(3, seed)
        # 0 and 1 tie on 3 points, 2 has none.
        result = borda_from_rankings([(0, 1, 2), (1, 0, 2)], 3, seed)
        assert result.details == {"leaders": [0, 1], "scores": [3, 3, 0], "winner_tie_broken": True}
        assert result.ranking == (*sorted((0, 1), key=order.index), 2) and result.tie_broken is True
        # A three-way tie.
        result = borda_from_rankings([(0, 1, 2), (1, 2, 0), (2, 0, 1)], 3, seed)
        assert result.details["scores"] == [3, 3, 3] and result.ranking == order
        assert result.details["winner_tie_broken"] is True
        winners.add(result.winner)
    assert winners == {0, 1, 2}


def test_no_preferences_no_winner():
    for seed in SEEDS:
        for result in (borda([[0, 0, 0]] * 3, seed), borda_from_rankings([], 3, seed), borda_from_rankings([(), ()], 3, seed)):
            assert result.winner is None and result.ranking == () and result.tie_broken is False
            assert result.details == {"leaders": [0, 1, 2], "scores": [0, 0, 0], "winner_tie_broken": False}


def test_invalid_input():
    for bad in (None, "abc", [[0, 1], [1]], [[0, -1], [0, 0]], [[1, 0], [0, 0]], [[0, 5, 0], [0, 0, 5], [5, 0, 0]], [[0]]):
        with pytest.raises(TallyError):
            borda(bad, b"seed")
        with pytest.raises(TallyError):
            borda_scores_from_pairwise(bad)
    for bad_n in (1, 65, True, "3", None):
        with pytest.raises(TallyError):
            borda_scores([], bad_n)
        with pytest.raises(TallyError):
            borda_from_rankings([], bad_n, b"seed")
    with pytest.raises(TallyError):
        borda_scores([(0, 0)], 2)
    with pytest.raises(TallyError):
        borda_scores([(0, 2)], 2)
    with pytest.raises(TallyError):
        borda(TENNESSEE_PAIRWISE, "seed")
    with pytest.raises(TallyError):
        borda_from_rankings(TENNESSEE, 4, None)
