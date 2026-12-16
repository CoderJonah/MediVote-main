"""Instant-runoff voting: worked examples, ties, and a slow independent count."""

import pytest

from medivote.errors import TallyError
from medivote.tally import IRVResult, IRVRound, irv, tally, tie_order

from .test_tally_support import (
    CHATTANOOGA,
    KNOXVILLE,
    MEMPHIS,
    NASHVILLE,
    SCHULZE_45,
    SEEDS,
    TENNESSEE,
    random_profile,
    reference_tie_order,
    rng_for,
)


def rounds_of(result):
    """(counts, continuing, exhausted, eliminated, tie_break) per round."""
    return [(r.counts, r.continuing, r.exhausted, r.eliminated, r.tie_break) for r in result.rounds]


# -- worked examples ------------------------------------------------------------


def test_tennessee():
    # Round 1: Memphis 42, Nashville 26, Knoxville 17, Chattanooga 15 -> Chattanooga out.
    # Round 2: her 15 go to Knoxville (32) -> Nashville (26) out.
    # Round 3: Nashville's 26 skip Chattanooga and reach Knoxville: 58 to 42.
    result = irv(TENNESSEE, 4, b"seed")
    assert result.winner == KNOXVILLE
    assert rounds_of(result) == [
        ((42, 26, 15, 17), 100, 0, CHATTANOOGA, "none"),
        ((42, 26, None, 32), 100, 0, NASHVILLE, "none"),
        ((42, None, None, 58), 100, 0, None, "none"),
    ]
    assert [r.number for r in result.rounds] == [1, 2, 3]
    assert [r.threshold for r in result.rounds] == [51, 51, 51]
    assert result.ranking == (KNOXVILLE, MEMPHIS, NASHVILLE, CHATTANOOGA)
    assert result.tie_broken is False and result.ranking_tie_break == "none"
    assert all(irv(TENNESSEE, 4, seed) == result for seed in SEEDS)


def test_majority_in_the_first_round_stops_the_count():
    result = irv([(0, 1, 2)] * 4 + [(1, 0, 2)] * 2 + [(2, 1, 0)], 3, b"seed")
    assert result.winner == 0 and result.ranking == (0, 1, 2)
    assert rounds_of(result) == [((4, 2, 1), 7, 0, None, "none")]
    assert result.tie_broken is False


def test_exactly_half_is_not_a_majority():
    # 5 of 10 is not strictly more than half, so the count goes on; the two
    # ballots for candidate 2 exhaust and 5 of the 8 that are left is enough.
    result = irv([(0,)] * 5 + [(1,)] * 3 + [(2,)] * 2, 3, b"seed")
    assert result.winner == 0
    assert rounds_of(result) == [((5, 3, 2), 10, 0, 2, "none"), ((5, 3, None), 8, 2, None, "none")]
    assert [r.threshold for r in result.rounds] == [6, 5]


def test_majority_is_of_continuing_ballots_not_of_all_ballots():
    # After candidate 2 goes, 4 of the 7 continuing ballots is a majority
    # although it is less than half of the 9 cast.
    result = irv([(0,)] * 4 + [(1,)] * 3 + [(2,)] * 2, 3, b"seed")
    assert result.winner == 0
    assert rounds_of(result) == [((4, 3, 2), 9, 0, 2, "none"), ((4, 3, None), 7, 2, None, "none")]
    assert result.rounds[-1].threshold == 4


def test_transfers_and_exhaustion():
    # 2 is eliminated and both of its ballots move to 1, who overtakes 0.
    result = irv([(0,)] * 4 + [(1,)] * 3 + [(2, 1)] * 2, 3, b"seed")
    assert result.winner == 1
    assert rounds_of(result) == [((4, 3, 2), 9, 0, 2, "none"), ((4, 5, None), 9, 0, None, "none")]
    assert result.ranking == (1, 0, 2)
    # The same, but one of 2's three ballots ranks nobody else and is exhausted.
    result = irv([(0,)] * 4 + [(1,)] * 4 + [(2, 1)] * 2 + [(2,)], 3, b"seed")
    assert result.winner == 1
    assert rounds_of(result) == [((4, 4, 3), 11, 0, 2, "none"), ((4, 6, None), 10, 1, None, "none")]


def test_blank_ballots_are_exhausted_from_the_start():
    result = irv([()] * 3 + [(0, 1)] * 2 + [(1, 0)], 2, b"seed")
    assert result.winner == 0
    assert rounds_of(result) == [((2, 1), 3, 3, None, "none")]
    full = tally("irv", 2, rankings=[()] * 3 + [(0, 1)] * 2 + [(1, 0)], tie_seed=b"seed")
    assert full.ballots == 6 and full.winner == 0


@pytest.mark.parametrize("ballots", [[], [()], [(), (), ()]])
def test_no_preferences_no_winner(ballots):
    for seed in SEEDS:
        result = irv(ballots, 3, seed)
        assert result.winner is None and result.ranking == () and result.tie_broken is False
        assert rounds_of(result) == [((0, 0, 0), 0, len(ballots), None, "none")]


def test_tie_resolved_by_earlier_rounds_backwards():
    ballots = [(0,)] * 6 + [(1, 0)] * 4 + [(2, 1)] * 3 + [(3, 2)] + [(3, 0)]
    result = irv(ballots, 4, b"seed")
    assert rounds_of(result) == [
        ((6, 4, 3, 2), 15, 0, 3, "none"),
        # 1 and 2 tie on 4; in round 1 candidate 2 had fewer (3 against 4), so 2 goes.
        ((7, 4, 4, None), 15, 0, 2, "earlier_rounds"),
        # 0 and 1 tie on 7; in round 2 candidate 1 had fewer (4 against 7), so 1 goes.
        ((7, 7, None, None), 14, 1, 1, "earlier_rounds"),
        ((11, None, None, None), 11, 4, None, "none"),
    ]
    assert result.winner == 0 and result.ranking == (0, 1, 2, 3)
    assert result.tie_broken is False
    assert all(irv(ballots, 4, seed) == result for seed in SEEDS)  # the seed was never consulted


def test_earlier_rounds_are_compared_most_recent_first():
    # Round 3: candidates 0 and 1 tie on 5.  Round 2 says 0 is weaker (4 < 5);
    # round 1 says 1 is weaker (3 < 4).  The more recent round decides: 0 goes.
    ballots = [(0,)] * 4 + [(1,)] * 3 + [(2,)] * 6 + [(3, 0)] + [(3,)] * 2 + [(4, 1)] * 2
    result = irv(ballots, 5, b"seed")
    assert rounds_of(result) == [
        ((4, 3, 6, 3, 2), 18, 0, 4, "none"),
        ((4, 5, 6, 3, None), 18, 0, 3, "none"),
        ((5, 5, 6, None, None), 16, 2, 0, "earlier_rounds"),
        ((None, 5, 6, None, None), 11, 7, None, "none"),
    ]
    assert result.winner == 2 and result.ranking == (2, 1, 0, 3, 4) and result.tie_broken is False
    assert all(irv(ballots, 5, seed) == result for seed in SEEDS)


def test_tie_resolved_by_seed_when_no_earlier_round_differs():
    ballots = [(0,), (1,), (2,)]
    winners = set()
    for seed in SEEDS + [bytes([s]) for s in range(24)]:
        order = tie_order(3, seed)
        result = irv(ballots, 3, seed)
        # Round 1: all tied, the last in the tie-break order goes.  Round 2: the
        # other two are tied in every round, so again the later one goes.
        assert [r.eliminated for r in result.rounds] == [order[2], order[1], None]
        assert [r.tie_break for r in result.rounds] == ["seed", "seed", "none"]
        assert result.winner == order[0] and result.ranking == order
        assert result.tie_broken is True and result.winner_tie_broken is True
        winners.add(result.winner)
    assert winners == {0, 1, 2}  # the result changes with the seed


def test_seed_tie_then_transfers():
    # Candidates 1 and 2 tie for last with no earlier round to compare: the seed
    # picks which goes, and the other inherits the votes and wins.
    ballots = [(0,)] * 4 + [(1, 2)] * 3 + [(2, 1)] * 3
    for seed in SEEDS:
        order = tie_order(3, seed)
        loser = max((1, 2), key=order.index)
        survivor = 3 - loser
        result = irv(ballots, 3, seed)
        assert result.rounds[0].eliminated == loser and result.rounds[0].tie_break == "seed"
        assert result.winner == survivor and result.tie_broken is True and result.winner_tie_broken is True
        assert result.rounds[1].counts[survivor] == 6 and result.rounds[1].counts[loser] is None


def test_ranking_of_the_losers_left_standing():
    # 0 wins at once.  1 and 2 both have 2 votes and there is no earlier round: seed.
    for seed in SEEDS:
        order = tie_order(3, seed)
        result = irv([(0,)] * 5 + [(1,)] * 2 + [(2,)] * 2, 3, seed)
        assert len(result.rounds) == 1 and result.winner == 0
        assert result.ranking == (0, *sorted((1, 2), key=order.index))
        assert result.ranking_tie_break == "seed" and result.tie_broken is True
        assert result.winner_tie_broken is False  # only the order of the losers was seeded
    # Candidates nobody voted for are ordered the same way.
    for seed in SEEDS:
        order = tie_order(4, seed)
        result = irv([(0, 1)] * 3 + [(1, 0)] * 2, 4, seed)
        assert result.ranking == (0, 1, *sorted((2, 3), key=order.index))
        assert result.ranking_tie_break == "seed" and result.tie_broken is True
    # A tie in the last round that an earlier round settles needs no seed.
    # Round 1: 9, 4, 3, 2 of 18 (9 is not more than half) -> 3 out; one of its
    # ballots goes to 2, the other is exhausted.  Round 2: 9, 4, 4 of 17: 0 wins.
    # 1 and 2 tie on 4, but 2 had only 3 in round 1, so 1 is placed ahead.
    ballots = [(0,)] * 9 + [(1,)] * 4 + [(2,)] * 3 + [(3, 2)] + [(3,)]
    result = irv(ballots, 4, b"seed")
    assert rounds_of(result) == [((9, 4, 3, 2), 18, 0, 3, "none"), ((9, 4, 4, None), 17, 1, None, "none")]
    assert result.ranking == (0, 1, 2, 3)
    assert result.ranking_tie_break == "earlier_rounds" and result.tie_broken is False
    assert all(irv(ballots, 4, seed) == result for seed in SEEDS)


def test_last_round_losers_are_separated_by_the_most_recent_round_first():
    # Round 1: 10, 3, 4, 2, 3 of 22 -> 3 out, both ballots to 1.
    # Round 2: 10, 5, 4, -, 3 of 22 -> 4 out, one ballot to 2 and two to 0.
    # Round 3: 12, 5, 5 of 22: 0 wins.  1 and 2 tie on 5.  In round 2 candidate 1
    # was ahead (5 to 4), in round 1 behind (3 to 4): the more recent round decides.
    ballots = [(0,)] * 10 + [(1,)] * 3 + [(2,)] * 4 + [(3, 1)] * 2 + [(4, 2)] + [(4, 0)] * 2
    for seed in SEEDS:
        result = irv(ballots, 5, seed)
        assert rounds_of(result) == [
            ((10, 3, 4, 2, 3), 22, 0, 3, "none"),
            ((10, 5, 4, None, 3), 22, 0, 4, "none"),
            ((12, 5, 5, None, None), 22, 0, None, "none"),
        ]
        assert result.ranking == (0, 1, 2, 4, 3)
        assert result.ranking_tie_break == "earlier_rounds"
        assert result.tie_broken is False and result.winner_tie_broken is False


def test_tie_between_candidates_nobody_voted_for_cannot_change_the_winner():
    # 2, 3 and 4 have no votes.  They are eliminated first, one per round, in an
    # order only the seed can choose, and nothing else about the count changes.
    ballots = [(0,)] * 3 + [(1, 0)] * 3 + [(5, 1)] * 2
    outcomes = set()
    for seed in SEEDS + [bytes([s]) for s in range(16)]:
        order = tie_order(6, seed)
        result = irv(ballots, 6, seed)
        dropped = sorted((2, 3, 4), key=order.index, reverse=True)
        assert [r.eliminated for r in result.rounds] == [*dropped, 5, None]
        assert [r.tie_break for r in result.rounds] == ["seed", "seed", "none", "none", "none"]
        assert [tuple(c for c in r.counts if c) for r in result.rounds] == [(3, 3, 2)] * 4 + [(3, 5)]
        assert result.winner == 1 and result.ranking == (1, 0, 5, *reversed(dropped))
        assert result.tie_broken is True and result.winner_tie_broken is False
        outcomes.add(result.ranking)
    assert len(outcomes) == 6  # every order of the three also-rans occurs


def test_one_candidate_is_eliminated_per_round_even_with_no_votes():
    ballots = [(0, 1)] * 2 + [(1, 0)] * 2 + [(2, 0)]
    result = irv(ballots, 4, b"seed")
    assert rounds_of(result) == [
        ((2, 2, 1, 0), 5, 0, 3, "none"),
        ((2, 2, 1, None), 5, 0, 2, "none"),
        ((3, 2, None, None), 5, 0, None, "none"),
    ]
    assert result.ranking == (0, 1, 2, 3) and result.tie_broken is False


def test_schulze_example_has_a_natural_tie():
    # First preferences A 10, B 8, C 12, D 7, E 8.  D goes, C gets his 7; then B
    # and E are tied on 8 in both rounds, so the seed decides which is eliminated.
    for seed in SEEDS:
        order = tie_order(5, seed)
        result = irv(SCHULZE_45, 5, seed)
        assert rounds_of(result)[0] == ((10, 8, 12, 7, 8), 45, 0, 3, "none")
        assert result.rounds[1].counts == (10, 8, 19, None, 8)
        assert result.rounds[1].tie_break == "seed"
        assert result.rounds[1].eliminated == max((1, 4), key=order.index)
        assert result.tie_broken is True


def test_result_objects():
    result = irv(TENNESSEE, 4, b"seed")
    assert isinstance(result, IRVResult) and all(isinstance(r, IRVRound) for r in result.rounds)
    assert result.to_obj() == {
        "ranking": [3, 0, 1, 2],
        "ranking_tie_break": "none",
        "rounds": [
            {"continuing": 100, "counts": [42, 26, 15, 17], "eliminated": 2, "exhausted": 0, "round": 1,
             "threshold": 51, "tie_break": "none"},
            {"continuing": 100, "counts": [42, 26, None, 32], "eliminated": 1, "exhausted": 0, "round": 2,
             "threshold": 51, "tie_break": "none"},
            {"continuing": 100, "counts": [42, None, None, 58], "eliminated": None, "exhausted": 0, "round": 3,
             "threshold": 51, "tie_break": "none"},
        ],
        "tie_broken": False,
        "winner": 3,
        "winner_tie_broken": False,
    }
    with pytest.raises(AttributeError):
        result.winner = 0
    with pytest.raises(TallyError):
        irv(TENNESSEE, 3, b"seed")  # a ballot names candidate 3
    with pytest.raises(TallyError):
        irv(TENNESSEE, 4, "seed")


# -- an independent slow count ---------------------------------------------------


def slow_irv(ballots, n, seed):
    """Recount every ballot from scratch each round; lexicographic tie-breaking.

    Written without looking at how medivote.tally.irv is structured: it keeps a
    set of eliminated candidates, re-reads every ballot each round, and breaks
    ties by comparing whole vote histories (this round, the one before, ...)
    as lists.  Returns (winner, ranking, rounds, seed_used, ranking_tie,
    seed_between_candidates_with_votes).
    """
    order = reference_tie_order(n, seed)
    place = {c: i for i, c in enumerate(order)}
    out = []
    history = []
    rounds = []
    seed_used = False
    seed_with_votes = False
    while True:
        votes = {c: 0 for c in range(n) if c not in out}
        exhausted = 0
        for ballot in ballots:
            alive = [c for c in ballot if c not in out]
            if alive:
                votes[alive[0]] += 1
            else:
                exhausted += 1
        history.append(votes)
        live = len(ballots) - exhausted
        shown = tuple(votes.get(c) for c in range(n))
        if live == 0:
            rounds.append((shown, live, exhausted, None, "none"))
            return None, (), rounds, False, "none", False

        def record(c):
            return [past[c] for past in reversed(history)]

        best = max(votes.values())
        if 2 * best > live or len(votes) == 1:
            (winner,) = [c for c in votes if votes[c] == best]
            rounds.append((shown, live, exhausted, None, "none"))
            rest = sorted((c for c in votes if c != winner), key=lambda c: ([-v for v in record(c)], place[c]))
            ranking_tie = "none"
            if len({votes[c] for c in rest}) < len(rest):
                ranking_tie = "earlier_rounds"
            if len({tuple(record(c)) for c in rest}) < len(rest):
                ranking_tie = "seed"
                seed_used = True
            return winner, (winner, *rest, *reversed(out)), rounds, seed_used, ranking_tie, seed_with_votes
        lowest_now = min(votes.values())
        weakest = min(record(c) for c in votes)
        tied = [c for c in votes if record(c) == weakest]
        how = "none"
        if sum(1 for c in votes if votes[c] == lowest_now) > 1:
            how = "earlier_rounds" if len(tied) == 1 else "seed"
        if len(tied) > 1:
            seed_used = True
            seed_with_votes = seed_with_votes or lowest_now > 0
        loser = max(tied, key=lambda c: place[c])
        rounds.append((shown, live, exhausted, loser, how))
        out.append(loser)


def test_slow_reference_agrees_on_the_worked_examples():
    winner, ranking, rounds, seed_used, _, _ = slow_irv(TENNESSEE, 4, b"seed")
    assert (winner, ranking, seed_used) == (KNOXVILLE, (KNOXVILLE, MEMPHIS, NASHVILLE, CHATTANOOGA), False)
    assert [r[0] for r in rounds] == [(42, 26, 15, 17), (42, 26, None, 32), (42, None, None, 58)]


def test_against_slow_reference_on_random_profiles():
    rng = rng_for("irv-brute-force")
    seen_seed_ties = seen_earlier = seen_exhausted = 0
    for trial in range(1500):
        n = rng.randint(2, 6)
        ballots = random_profile(rng, n, rng.randint(0, 14))
        seed = SEEDS[trial % len(SEEDS)]
        result = irv(ballots, n, seed)
        winner, ranking, rounds, seed_used, ranking_tie, seed_with_votes = slow_irv(ballots, n, seed)
        assert result.winner == winner
        assert result.winner_tie_broken == seed_with_votes
        assert result.ranking == ranking
        assert rounds_of(result) == rounds
        assert result.tie_broken == seed_used
        assert result.ranking_tie_break == ranking_tie
        # The same count through the entry point.
        full = tally("irv", n, rankings=ballots, tie_seed=seed)
        assert (full.winner, full.ranking, full.tie_broken) == (winner, ranking, seed_used)
        assert full.irv_winner == winner and full.details["irv"] == result.to_obj()
        seen_seed_ties += seed_used
        seen_earlier += any(r.tie_break == "earlier_rounds" for r in result.rounds)
        seen_exhausted += result.rounds[-1].exhausted > result.rounds[0].exhausted
    # The generator really exercises the interesting paths.
    assert seen_seed_ties > 100 and seen_earlier > 20 and seen_exhausted > 100


def test_structural_invariants_and_ballot_order():
    rng = rng_for("irv-invariants")
    for trial in range(600):
        n = rng.randint(2, 7)
        ballots = random_profile(rng, n, rng.randint(0, 25))
        seed = SEEDS[trial % len(SEEDS)]
        result = irv(ballots, n, seed)
        shuffled = ballots[:]
        rng.shuffle(shuffled)
        assert irv(shuffled, n, seed) == result  # ballot order never matters
        assert len(result.rounds) <= n
        gone = []
        for r in result.rounds:
            assert r.continuing + r.exhausted == len(ballots)
            assert sum(c for c in r.counts if c is not None) == r.continuing
            assert [c is None for c in r.counts] == [c in gone for c in range(n)]
            assert r.threshold == r.continuing // 2 + 1
            if r.eliminated is not None:
                assert r.counts[r.eliminated] == min(c for c in r.counts if c is not None)
                gone.append(r.eliminated)
        assert all(r.eliminated is not None for r in result.rounds[:-1]) and result.rounds[-1].eliminated is None
        if any(ballots):
            last = result.rounds[-1]
            assert result.winner is not None and sorted(result.ranking) == list(range(n))
            assert result.ranking[0] == result.winner
            assert 2 * last.counts[result.winner] > last.continuing  # a real majority of continuing ballots
            assert all(r.continuing >= 1 for r in result.rounds)
            assert tuple(reversed(gone)) == result.ranking[n - len(gone):]
            # Nobody had a majority in any earlier round.
            for r in result.rounds[:-1]:
                assert all(2 * c <= r.continuing for c in r.counts if c is not None)
        else:
            assert result.winner is None and result.ranking == ()
        if not result.tie_broken:
            assert all(irv(ballots, n, other) == result for other in SEEDS)
        # The narrow flag: when it is off, the seed cannot change the winner (or the flag).
        others = [irv(ballots, n, other) for other in SEEDS]
        assert all(o.winner_tie_broken == result.winner_tie_broken for o in others)
        assert all(o.tie_broken == result.tie_broken for o in others)
        assert result.tie_broken or not result.winner_tie_broken
        if not result.winner_tie_broken:
            assert all(o.winner == result.winner for o in others)
