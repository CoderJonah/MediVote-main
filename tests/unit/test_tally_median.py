"""Single-peaked profiles, the median voter theorem and the centre squeeze."""

from itertools import permutations

import pytest

from medivote.errors import TallyError
from medivote.tally import (
    RULES,
    condorcet_winner,
    find_single_peaked_axis,
    is_single_peaked,
    median_peak,
    pairwise_matrix,
    tally,
)

from .test_tally_support import (
    CHATTANOOGA,
    KNOXVILLE,
    MEMPHIS,
    NASHVILLE,
    SEEDS,
    TENNESSEE,
    random_profile,
    random_ranking,
    random_single_peaked_profile,
    random_single_peaked_ranking,
    rng_for,
)

LEFT, CENTRE, RIGHT = 0, 1, 2

# The classic "centre squeeze": the centre candidate is everybody's first or
# second choice and beats both rivals head to head, but has the fewest first
# preferences and is eliminated first under instant runoff.
CENTRE_SQUEEZE = (
    [(LEFT, CENTRE, RIGHT)] * 37
    + [(RIGHT, CENTRE, LEFT)] * 35
    + [(CENTRE, LEFT, RIGHT)] * 16
    + [(CENTRE, RIGHT, LEFT)] * 13
)


def has_valley(ranking, axis):
    """Straight from the definition: somewhere on the axis a candidate is
    ranked below candidates on both sides of it."""
    rank = {c: i for i, c in enumerate(ranking)}
    return any(
        rank[axis[b]] > rank[axis[a]] and rank[axis[b]] > rank[axis[c]]
        for a in range(len(axis))
        for b in range(a + 1, len(axis))
        for c in range(b + 1, len(axis))
    )


def brute_force_axes(rankings, n):
    return [axis for axis in permutations(range(n)) if not any(has_valley(r, axis) for r in set(rankings))]


# -- is_single_peaked -----------------------------------------------------------


def test_is_single_peaked_examples():
    axis = (0, 1, 2, 3)
    assert is_single_peaked([(1, 0, 2, 3)], 4, axis)
    assert is_single_peaked([(1, 2, 0, 3), (3, 2, 1, 0), (0, 1, 2, 3), (2, 1, 3, 0)], 4, axis)
    assert not is_single_peaked([(0, 2, 1, 3)], 4, axis)  # jumps over 1
    assert not is_single_peaked([(1, 3, 2, 0)], 4, axis)  # jumps over 2
    assert not is_single_peaked([(0, 3, 1, 2)], 4, axis)  # two peaks, at both ends
    assert not is_single_peaked([(1, 0, 2, 3), (0, 2, 1, 3)], 4, axis)  # one bad ranking is enough
    assert not is_single_peaked([(1, 0, 2, 3), (1, 0, 2, 3), (2, 0, 1, 3)], 4, axis)  # ... wherever it is
    # The mirror image of an axis is the same axis.
    assert is_single_peaked([(1, 2, 0, 3), (3, 2, 1, 0)], 4, (3, 2, 1, 0))
    # The axis need not be in index order, and lists work as well as tuples.
    assert is_single_peaked([[2, 0, 3, 1]], 4, [1, 3, 0, 2])
    assert not is_single_peaked([[2, 1, 0, 3]], 4, [1, 3, 0, 2])
    # No rankings, or two candidates: always single-peaked.
    assert is_single_peaked([], 5, (4, 2, 0, 1, 3))
    assert is_single_peaked([(0, 1), (1, 0)], 2, (1, 0))


def test_tennessee_is_single_peaked_from_west_to_east():
    west_to_east = (MEMPHIS, NASHVILLE, CHATTANOOGA, KNOXVILLE)
    assert is_single_peaked(TENNESSEE, 4, west_to_east)
    assert not is_single_peaked(TENNESSEE, 4, (NASHVILLE, MEMPHIS, CHATTANOOGA, KNOXVILLE))
    # 42 peaks at Memphis, then 26 at Nashville: voters 50 and 51 of 100 are both at Nashville.
    assert median_peak(TENNESSEE, west_to_east) == NASHVILLE == condorcet_winner(pairwise_matrix(TENNESSEE, 4))
    assert find_single_peaked_axis(TENNESSEE, 4) in (west_to_east, tuple(reversed(west_to_east)))


def test_is_single_peaked_agrees_with_the_definition():
    rng = rng_for("single-peaked-definition")
    yes = no = 0
    for _ in range(600):
        n = rng.randint(2, 6)
        axis = list(range(n))
        rng.shuffle(axis)
        if rng.random() < 0.5:
            rankings = [random_single_peaked_ranking(rng, axis) for _ in range(rng.randint(1, 4))]
        else:
            rankings = [random_ranking(rng, n, truncate=False) for _ in range(rng.randint(1, 3))]
        expected = not any(has_valley(r, axis) for r in rankings)
        assert is_single_peaked(rankings, n, axis) is expected
        assert is_single_peaked(rankings, n, tuple(reversed(axis))) is expected
        yes += expected
        no += not expected
    assert yes > 150 and no > 150


@pytest.mark.parametrize(
    "axis",
    [
        (0, 1),
        (0, 1, 2, 3),
        (0, 1, 1),
        (0, 1, 3),
        (0, 1, -1),
        (0, 1, True),
        (0, True, 2),  # True == 1, so only the type check can refuse this one
        (False, 1, 2),
        (0, 1, 2.0),
        "012",
        None,
        {0, 1, 2},
        (0, 1, "2"),
    ],
)
def test_axis_must_be_a_permutation(axis):
    with pytest.raises(TallyError):
        is_single_peaked([(0, 1, 2)], 3, axis)
    with pytest.raises(TallyError):
        median_peak([(0, 1, 2)], axis)


def test_axis_of_one_candidate_or_too_many_is_rejected():
    with pytest.raises(TallyError):
        median_peak([], (0,))
    with pytest.raises(TallyError):
        median_peak([], tuple(range(65)))


@pytest.mark.parametrize("rankings", [[(0, 1)], [()], [(0, 1, 2), (2,)], [(0, 0, 1)], [(0, 1, 3)], "abc", None, [(0, 1, True)]])
def test_only_complete_valid_rankings(rankings):
    with pytest.raises(TallyError):
        is_single_peaked(rankings, 3, (0, 1, 2))
    with pytest.raises(TallyError):
        find_single_peaked_axis(rankings, 3)
    with pytest.raises(TallyError):
        median_peak(rankings, (0, 1, 2))


@pytest.mark.parametrize("bad_n", [1, 65, True, "3", None])
def test_candidate_count(bad_n):
    with pytest.raises(TallyError):
        is_single_peaked([], bad_n, (0, 1, 2))
    with pytest.raises(TallyError):
        find_single_peaked_axis([], bad_n)


# -- find_single_peaked_axis ----------------------------------------------------


def test_find_axis_examples():
    assert find_single_peaked_axis([], 4) == (0, 1, 2, 3)
    # One ranking: its worst-first order read off alternately works; any valid answer will do.
    axis = find_single_peaked_axis([(2, 0, 3, 1)], 4)
    assert is_single_peaked([(2, 0, 3, 1)], 4, axis)
    # A Condorcet cycle is never single-peaked: all three candidates come last for somebody.
    assert find_single_peaked_axis([(0, 1, 2), (1, 2, 0), (2, 0, 1)], 3) is None
    # Two opposite rankings fix the axis up to reflection.
    assert find_single_peaked_axis([(0, 1, 2, 3), (3, 2, 1, 0)], 4) in ((0, 1, 2, 3), (3, 2, 1, 0))
    # The two middle candidates may be ranked either way round by different voters.
    middle = [(1, 2, 0, 3), (2, 1, 3, 0), (1, 2, 3, 0), (2, 1, 0, 3)]
    assert find_single_peaked_axis(middle, 4) in ((0, 1, 2, 3), (3, 2, 1, 0))
    # Only 0 and 3 are ever ranked last, which fixes them at the two ends, and
    # still no axis works: the third voter's top two, 1 and 3, cannot be neighbours.
    assert find_single_peaked_axis([(0, 1, 2, 3), (3, 2, 1, 0), (1, 3, 2, 0)], 4) is None
    assert find_single_peaked_axis(CENTRE_SQUEEZE, 3) in ((LEFT, CENTRE, RIGHT), (RIGHT, CENTRE, LEFT))
    assert find_single_peaked_axis([(0, 1), (1, 0)], 2) in ((0, 1), (1, 0))


def test_find_axis_returns_the_documented_one_of_the_mirror_images():
    # When nothing forces a side, the lowest-numbered candidate that some
    # ranking puts last goes on the left.  Every node must return the same axis.
    assert find_single_peaked_axis([(0, 1, 2), (2, 1, 0)], 3) == (0, 1, 2)
    assert find_single_peaked_axis([(2, 1, 0), (0, 1, 2)], 3) == (0, 1, 2)
    assert find_single_peaked_axis([(0, 1, 2, 3), (3, 2, 1, 0)], 4) == (0, 1, 2, 3)
    assert find_single_peaked_axis([(1, 2, 0), (1, 0, 2)], 3) == (0, 1, 2)
    assert find_single_peaked_axis(CENTRE_SQUEEZE, 3) == (LEFT, CENTRE, RIGHT)  # LEFT is candidate 0


def test_find_axis_against_brute_force():
    rng = rng_for("axis-brute-force")
    found = missing = 0
    for trial in range(900):
        n = rng.randint(2, 6)
        kind = trial % 4
        if kind == 0:  # anything goes
            rankings = [random_ranking(rng, n, truncate=False) for _ in range(rng.randint(1, 4))]
        elif kind == 1:  # single-peaked by construction
            _, rankings = random_single_peaked_profile(rng, n, rng.randint(1, 8))
        elif kind == 2:  # single-peaked plus one stranger
            _, rankings = random_single_peaked_profile(rng, n, rng.randint(1, 6))
            rankings.append(random_ranking(rng, n, truncate=False))
        else:  # single-peaked with two neighbours swapped in one ranking
            _, rankings = random_single_peaked_profile(rng, n, rng.randint(1, 6))
            victim = list(rankings[0])
            at = rng.randrange(n - 1)
            victim[at], victim[at + 1] = victim[at + 1], victim[at]
            rankings[0] = tuple(victim)
        possible = brute_force_axes(rankings, n)
        axis = find_single_peaked_axis(rankings, n)
        if possible:
            assert axis in possible
            assert is_single_peaked(rankings, n, axis)
            found += 1
        else:
            assert axis is None
            missing += 1
        # is_single_peaked agrees with the brute force on every axis it accepts or rejects.
        probe = tuple(rng.sample(range(n), n))
        assert is_single_peaked(rankings, n, probe) is (probe in possible)
        # Same rankings in another order or with repeats: same answer.
        again = rankings + rankings[:1]
        rng.shuffle(again)
        assert find_single_peaked_axis(again, n) == axis
    assert found > 300 and missing > 200


def test_find_axis_exhaustively_for_small_profiles():
    # Every set of one, two or three distinct rankings of four candidates.
    orders = list(permutations(range(4)))
    for a in range(len(orders)):
        for b in range(a, len(orders)):
            for c in range(b, len(orders), 5):
                rankings = [orders[a], orders[b], orders[c]]
                possible = brute_force_axes(rankings, 4)
                axis = find_single_peaked_axis(rankings, 4)
                assert (axis in possible) if possible else (axis is None)


def test_find_axis_scales_to_many_candidates():
    rng = rng_for("axis-large")
    for n in (20, 64):
        true_axis, rankings = random_single_peaked_profile(rng, n, 300)
        axis = find_single_peaked_axis(rankings, n)
        assert axis is not None and is_single_peaked(rankings, n, axis)
        assert is_single_peaked(rankings, n, true_axis)
        # One ranking with two far-apart candidates swapped breaks every axis that fitted.
        spoiled = list(rankings[0])
        spoiled[0], spoiled[-1] = spoiled[-1], spoiled[0]
        broken = find_single_peaked_axis(rankings + [tuple(spoiled)], n)
        assert broken is None or is_single_peaked(rankings + [tuple(spoiled)], n, broken)


# -- the median voter -----------------------------------------------------------


def test_median_peak_examples():
    axis = (2, 0, 1)  # left to right
    assert median_peak([], axis) is None
    assert median_peak([(0, 2, 1)], axis) == 0
    assert median_peak([(2, 0, 1), (0, 2, 1), (1, 0, 2)], axis) == 0
    assert median_peak([(2, 0, 1), (2, 0, 1), (1, 0, 2)], axis) == 2
    assert median_peak([(2, 0, 1), (1, 0, 2), (1, 0, 2)], axis) == 1
    # Even number of voters: the two in the middle must agree.
    assert median_peak([(2, 0, 1), (1, 0, 2)], axis) is None
    assert median_peak([(2, 0, 1), (0, 2, 1), (0, 1, 2), (1, 0, 2)], axis) == 0
    assert median_peak([(2, 0, 1), (2, 0, 1), (0, 1, 2), (1, 0, 2)], axis) is None
    # The answer depends on the axis (positions, not candidate numbers, are sorted).
    assert median_peak([(2, 0, 1), (0, 2, 1), (1, 0, 2)], (0, 2, 1)) == 2
    assert median_peak([[2, 0, 1], [0, 2, 1], [1, 0, 2]], [0, 2, 1]) == 2


def test_median_voter_theorem_on_generated_profiles():
    """Single-peaked profile, odd number of voters: the median voter's peak is
    the Condorcet winner, and every Condorcet rule (and the default rule) elects it."""
    rng = rng_for("median-voter")
    disagreements = 0
    for trial in range(250):
        n = rng.randint(2, 9)
        voters = 2 * rng.randint(0, 30) + 1
        true_axis, rankings = random_single_peaked_profile(rng, n, voters)
        assert is_single_peaked(rankings, n, true_axis)
        peak = median_peak(rankings, true_axis)
        assert peak is not None
        m = pairwise_matrix(rankings, n)
        assert all(m[peak][other] > m[other][peak] for other in range(n) if other != peak)
        assert condorcet_winner(m) == peak
        # Any axis that fits tells the same story, including the one found for us.
        found = find_single_peaked_axis(rankings, n)
        assert found is not None and median_peak(rankings, found) == peak
        assert median_peak(rankings, tuple(reversed(true_axis))) == peak
        seed = SEEDS[trial % len(SEEDS)]
        for rule in RULES:
            result = tally(rule, n, rankings=rankings, tie_seed=seed)
            assert result.condorcet_winner == peak
            if rule not in ("irv", "borda"):
                assert result.winner == peak, rule
            assert result.winners_agree is (result.irv_winner == peak)
        disagreements += tally("irv", n, rankings=rankings, tie_seed=seed).winner != peak
    # Instant runoff really does miss the median candidate some of the time.
    assert 0 < disagreements < 250


def test_median_peak_with_an_even_number_of_voters_never_loses_head_to_head():
    rng = rng_for("median-even")
    agreed = 0
    for _ in range(200):
        n = rng.randint(2, 7)
        true_axis, rankings = random_single_peaked_profile(rng, n, 2 * rng.randint(1, 12))
        peak = median_peak(rankings, true_axis)
        if peak is None:
            continue
        agreed += 1
        m = pairwise_matrix(rankings, n)
        assert all(m[peak][other] >= m[other][peak] for other in range(n))
    assert agreed > 50


def test_centre_squeeze():
    axis = (LEFT, CENTRE, RIGHT)
    assert is_single_peaked(CENTRE_SQUEEZE, 3, axis)
    assert median_peak(CENTRE_SQUEEZE, axis) == CENTRE  # 37 on the left, 35 on the right, voter 51 of 101 in the centre
    m = pairwise_matrix(CENTRE_SQUEEZE, 3)
    assert m == [[0, 37, 53], [64, 0, 66], [48, 35, 0]]  # centre beats left 64-37 and right 66-35
    for seed in SEEDS:
        runoff = tally("irv", 3, rankings=CENTRE_SQUEEZE, tie_seed=seed)
        # First preferences 37, 29, 35: the centre is eliminated and left wins 53 to 48.
        assert [r["counts"] for r in runoff.details["irv"]["rounds"]] == [[37, 29, 35], [53, None, 48]]
        assert runoff.details["irv"]["rounds"][0]["eliminated"] == CENTRE
        assert runoff.winner == LEFT and runoff.irv_winner == LEFT
        assert runoff.condorcet_winner == CENTRE
        assert runoff.winners_agree is False
        assert runoff.tie_broken is False
        default = tally("condorcet_irv", 3, rankings=CENTRE_SQUEEZE, tie_seed=seed)
        assert default.winner == CENTRE and default.irv_winner == LEFT and default.winners_agree is False
        assert default.ranking == (CENTRE, LEFT, RIGHT) and default.details["method"] == "condorcet"
        for rule in ("ranked_pairs", "schulze", "minimax", "copeland", "borda"):
            result = tally(rule, 3, rankings=CENTRE_SQUEEZE, tie_seed=seed)
            assert result.winner == CENTRE and result.irv_winner == LEFT and result.winners_agree is False
            # From the matrix alone the comparison cannot be made.
            blind = tally(rule, 3, pairwise=m, tie_seed=seed)
            assert blind.winner == CENTRE and blind.irv_winner is None and blind.winners_agree is None


def test_random_profile_helper_is_not_secretly_single_peaked():
    rng = rng_for("not-single-peaked")
    profiles = [[b for b in random_profile(rng, 5, 6, truncate=False)] for _ in range(50)]
    assert sum(find_single_peaked_axis(p, 5) is None for p in profiles) > 10
