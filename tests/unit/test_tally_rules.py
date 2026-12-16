"""The entry point: tally(), TallyResult and the properties every rule shares."""

import dataclasses

import pytest

from medivote.codec import canonical_bytes, canonical_loads
from medivote.errors import MediVoteError, TallyError
from medivote.tally import (
    DEFAULT_RULE,
    MAX_BALLOTS,
    RANKING_ONLY_RULES,
    RULES,
    TallyResult,
    pairwise_matrix,
    rule_needs_rankings,
    tally,
    tie_order,
)

from .test_tally_support import (
    A,
    CHATTANOOGA,
    KNOXVILLE,
    MEMPHIS,
    NASHVILLE,
    SCHULZE_45,
    SEEDS,
    TENNESSEE,
    TENNESSEE_PAIRWISE,
    letters,
    random_profile,
    relabel,
    rng_for,
)

MATRIX_RULES = ("ranked_pairs", "schulze", "minimax", "copeland", "borda")
CYCLE_3 = [(0, 1, 2), (1, 2, 0), (2, 0, 1)]


# -- the registry ---------------------------------------------------------------


def test_registry():
    assert RULES == ("condorcet_irv", "irv", "ranked_pairs", "schulze", "minimax", "copeland", "borda")
    assert RANKING_ONLY_RULES == ("condorcet_irv", "irv")
    assert DEFAULT_RULE == "condorcet_irv" and DEFAULT_RULE in RULES
    assert set(MATRIX_RULES) | set(RANKING_ONLY_RULES) == set(RULES)
    assert [rule_needs_rankings(rule) for rule in RULES] == [True, True, False, False, False, False, False]
    for unknown in ("plurality", "", "IRV", "irv ", None, 3, b"irv", ("irv",)):
        with pytest.raises(TallyError):
            rule_needs_rankings(unknown)


# -- arguments ------------------------------------------------------------------


@pytest.mark.parametrize("rule", ["plurality", "", "IRV", "irv ", None, 3, b"irv", ("irv",), ["irv"]])
def test_unknown_rule(rule):
    with pytest.raises(TallyError):
        tally(rule, 4, rankings=TENNESSEE, tie_seed=b"seed")
    with pytest.raises(TallyError):
        tally(rule, 4, pairwise=TENNESSEE_PAIRWISE, tie_seed=b"seed")


@pytest.mark.parametrize("rule", RULES)
def test_exactly_one_of_rankings_and_pairwise(rule):
    with pytest.raises(TallyError, match="exactly one"):
        tally(rule, 4, tie_seed=b"seed")
    with pytest.raises(TallyError, match="exactly one"):
        tally(rule, 4, rankings=None, pairwise=None, tie_seed=b"seed")
    with pytest.raises(TallyError, match="exactly one"):
        tally(rule, 4, rankings=TENNESSEE, pairwise=TENNESSEE_PAIRWISE, tie_seed=b"seed")
    with pytest.raises(TallyError, match="exactly one"):
        tally(rule, 4, rankings=[], pairwise=[[0] * 4] * 4, tie_seed=b"seed")
    with pytest.raises(TypeError):
        tally(rule, 4, TENNESSEE, tie_seed=b"seed")  # the ballots must be passed by keyword


@pytest.mark.parametrize("rule", RANKING_ONLY_RULES)
def test_ranking_rules_refuse_a_bare_matrix(rule):
    with pytest.raises(TallyError, match="needs the rankings"):
        tally(rule, 4, pairwise=TENNESSEE_PAIRWISE, tie_seed=b"seed")
    assert tally(rule, 4, rankings=TENNESSEE, tie_seed=b"seed").winner is not None


@pytest.mark.parametrize("rule", RULES)
def test_errors_are_tally_errors(rule):
    for kwargs in (
        {"rankings": [(0, 0)]},
        {"rankings": [(0, 4)]},
        {"rankings": "0123"},
        {"pairwise": [[0, 1], [1, 0]]},  # wrong size for four candidates
        {"pairwise": [[0, 9, 0, 0], [0, 0, 9, 0], [9, 0, 0, 0], [0, 0, 0, 0]]},  # impossible cycle
        {"rankings": TENNESSEE, "tie_seed": "seed"},
    ):
        with pytest.raises(TallyError) as caught:
            tally(rule, 4, **{"tie_seed": b"seed", **kwargs})
        assert isinstance(caught.value, MediVoteError)


# -- the published example through every rule -----------------------------------

TENNESSEE_EXPECTED = {
    "condorcet_irv": (NASHVILLE, (NASHVILLE, KNOXVILLE, MEMPHIS, CHATTANOOGA)),
    "irv": (KNOXVILLE, (KNOXVILLE, MEMPHIS, NASHVILLE, CHATTANOOGA)),
    "ranked_pairs": (NASHVILLE, (NASHVILLE, CHATTANOOGA, KNOXVILLE, MEMPHIS)),
    "schulze": (NASHVILLE, (NASHVILLE, CHATTANOOGA, KNOXVILLE, MEMPHIS)),
    "minimax": (NASHVILLE, (NASHVILLE, MEMPHIS, CHATTANOOGA, KNOXVILLE)),
    "copeland": (NASHVILLE, (NASHVILLE, CHATTANOOGA, KNOXVILLE, MEMPHIS)),
    "borda": (NASHVILLE, (NASHVILLE, CHATTANOOGA, MEMPHIS, KNOXVILLE)),
}


@pytest.mark.parametrize("rule", RULES)
def test_tennessee_from_rankings(rule):
    result = tally(rule, 4, rankings=TENNESSEE, tie_seed=b"seed")
    assert isinstance(result, TallyResult)
    assert (result.winner, result.ranking) == TENNESSEE_EXPECTED[rule]
    assert result.rule == rule and result.n_candidates == 4 and result.ballots == 100
    assert result.pairwise == tuple(map(tuple, TENNESSEE_PAIRWISE))
    # Whatever the rule: Nashville is the Condorcet winner, Knoxville wins the
    # instant runoff, and the result says that they differ.
    assert result.condorcet_winner == NASHVILLE
    assert result.irv_winner == KNOXVILLE
    assert result.winners_agree is False
    assert result.tie_broken is False
    assert result.details["irv"]["winner"] == KNOXVILLE and len(result.details["irv"]["rounds"]) == 3
    assert all(tally(rule, 4, rankings=TENNESSEE, tie_seed=seed) == result for seed in SEEDS)
    assert tally(rule, 4, rankings=[list(b) for b in TENNESSEE], tie_seed=b"seed") == result  # lists are fine


@pytest.mark.parametrize("rule", MATRIX_RULES)
def test_tennessee_from_the_matrix_alone(rule):
    result = tally(rule, 4, pairwise=TENNESSEE_PAIRWISE, tie_seed=b"seed")
    from_ballots = tally(rule, 4, rankings=TENNESSEE, tie_seed=b"seed")
    assert (result.winner, result.ranking) == TENNESSEE_EXPECTED[rule]
    assert result.ballots == 100 and result.condorcet_winner == NASHVILLE
    assert result.irv_winner is None and result.winners_agree is None  # nothing to run instant runoff on
    assert "irv" not in result.details
    assert result.details == {k: v for k, v in from_ballots.details.items() if k != "irv"}
    assert result.pairwise == from_ballots.pairwise and result.tie_broken == from_ballots.tie_broken
    assert tally(rule, 4, pairwise=tuple(map(tuple, TENNESSEE_PAIRWISE)), tie_seed=b"seed") == result


def test_condorcet_irv_falls_back_to_instant_runoff_when_there_is_a_cycle():
    # A over B 68-32, B over C 72-28, C over A 52-48: no Condorcet winner.
    ballots = [letters("ABC")] * 40 + [letters("BCA")] * 24 + [letters("CAB")] * 28 + [letters("BAC")] * 8
    result = tally("condorcet_irv", 3, rankings=ballots, tie_seed=b"seed")
    # First preferences A 40, B 32, C 28: C is eliminated and A wins 68 to 32.
    assert result.condorcet_winner is None and result.irv_winner == A and result.winner == A
    assert result.winners_agree is None  # there is no Condorcet winner to agree with
    assert result.details["method"] == "irv" and result.details["smith_set"] == [0, 1, 2]
    assert result.ranking == tally("irv", 3, rankings=ballots, tie_seed=b"seed").ranking == (0, 1, 2)
    assert [r["counts"] for r in result.details["irv"]["rounds"]] == [[40, 32, 28], [68, 32, None]]


def test_winners_agree_true():
    result = tally("condorcet_irv", 3, rankings=[(0, 1, 2), (0, 1, 2), (1, 0, 2)], tie_seed=b"seed")
    assert result.condorcet_winner == result.irv_winner == result.winner == 0
    assert result.winners_agree is True
    assert result.details["method"] == "condorcet"


# -- to_obj ---------------------------------------------------------------------


def test_to_obj_golden():
    result = tally("condorcet_irv", 3, rankings=[(0, 1, 2), (0, 1, 2), (1, 0, 2)], tie_seed=b"seed")
    expected = {
        "ballots": 3,
        "condorcet_winner": 0,
        "details": {
            "irv": {
                "ranking": [0, 1, 2],
                "ranking_tie_break": "none",
                "rounds": [
                    {"continuing": 3, "counts": [2, 1, 0], "eliminated": None, "exhausted": 0, "round": 1,
                     "threshold": 2, "tie_break": "none"}
                ],
                "tie_broken": False,
                "winner": 0,
                "winner_tie_broken": False,
            },
            "method": "condorcet",
            "smith_set": [0],
            "winner_tie_broken": False,
        },
        "irv_winner": 0,
        "n_candidates": 3,
        "pairwise": [[0, 2, 3], [1, 0, 3], [0, 0, 0]],
        "ranking": [0, 1, 2],
        "rule": "condorcet_irv",
        "tie_broken": False,
        "winner": 0,
        "winners_agree": True,
    }
    assert result.to_obj() == expected
    assert canonical_bytes(result.to_obj()) == (
        b'{"ballots":3,"condorcet_winner":0,"details":{"irv":{"ranking":[0,1,2],"ranking_tie_break":"none",'
        b'"rounds":[{"continuing":3,"counts":[2,1,0],"eliminated":null,"exhausted":0,"round":1,"threshold":2,'
        b'"tie_break":"none"}],"tie_broken":false,"winner":0,"winner_tie_broken":false},"method":"condorcet",'
        b'"smith_set":[0],"winner_tie_broken":false},"irv_winner":0,"n_candidates":3,'
        b'"pairwise":[[0,2,3],[1,0,3],[0,0,0]],"ranking":[0,1,2],'
        b'"rule":"condorcet_irv","tie_broken":false,"winner":0,"winners_agree":true}'
    )
    from_matrix = tally("schulze", 3, pairwise=[[0, 2, 3], [1, 0, 3], [0, 0, 0]], tie_seed=b"seed")
    assert canonical_bytes(from_matrix.to_obj()) == (
        b'{"ballots":3,"condorcet_winner":0,"details":{"potential_winners":[0],"smith_set":[0],'
        b'"strength":"winning_votes","strengths":[[0,2,3],[0,0,3],[0,0,0]],"winner_tie_broken":false},'
        b'"irv_winner":null,"n_candidates":3,'
        b'"pairwise":[[0,2,3],[1,0,3],[0,0,0]],"ranking":[0,1,2],"rule":"schulze","tie_broken":false,"winner":0,'
        b'"winners_agree":null}'
    )


def only_json_types(value):
    if value is None or type(value) in (bool, int, str):
        return True
    if type(value) is list:
        return all(only_json_types(item) for item in value)
    if type(value) is dict:
        return all(type(key) is str and only_json_types(item) for key, item in value.items())
    return False


@pytest.mark.parametrize("rule", RULES)
def test_to_obj_is_canonical_json_and_a_fresh_copy(rule):
    for ballots, n in ((TENNESSEE, 4), (SCHULZE_45, 5), (CYCLE_3, 3), ([], 2), ([(), (1,)], 3)):
        result = tally(rule, n, rankings=ballots, tie_seed=b"seed")
        obj = result.to_obj()
        assert set(obj) == {
            "ballots", "condorcet_winner", "details", "irv_winner", "n_candidates", "pairwise", "ranking", "rule",
            "tie_broken", "winner", "winners_agree",
        }
        assert set(obj) == {f.name for f in dataclasses.fields(TallyResult)}
        assert only_json_types(obj)  # no tuples, no floats, nothing exotic
        encoded = canonical_bytes(obj)
        assert canonical_loads(encoded) == obj
        assert canonical_bytes(tally(rule, n, rankings=ballots, tie_seed=b"seed").to_obj()) == encoded
        # Changing what to_obj() returned does not change the result.
        obj["pairwise"][0][0] = 99
        obj["ranking"].append(99)
        obj["details"]["injected"] = True
        obj["details"]["irv"]["rounds"].clear()
        assert canonical_bytes(result.to_obj()) == encoded


def test_result_is_frozen_hashable_and_comparable():
    first = tally("schulze", 4, rankings=TENNESSEE, tie_seed=b"seed")
    second = tally("schulze", 4, rankings=list(reversed(TENNESSEE)), tie_seed=b"other")
    assert first == second and hash(first) == hash(second)
    assert first != tally("minimax", 4, rankings=TENNESSEE, tie_seed=b"seed")
    assert len({first, second}) == 1
    with pytest.raises(dataclasses.FrozenInstanceError):
        first.winner = MEMPHIS
    with pytest.raises(dataclasses.FrozenInstanceError):
        first.details = {}


def test_to_obj_refuses_anything_canonical_json_cannot_carry():
    result = tally("borda", 2, rankings=[(0, 1)], tie_seed=b"seed")
    for junk in (1.5, b"bytes", {1, 2}, object()):
        broken = dataclasses.replace(result, details={"x": junk})
        with pytest.raises(TallyError):
            broken.to_obj()


# -- ballots count --------------------------------------------------------------


def test_ballot_count():
    blanks = [(0, 1, 2)] * 3 + [()] * 2 + [(1,)]
    m = pairwise_matrix(blanks, 3)
    for rule in RULES:
        assert tally(rule, 3, rankings=blanks, tie_seed=b"seed").ballots == 6  # blank ballots are ballots
    for rule in MATRIX_RULES:
        # A matrix cannot show the blank ballots: 4 is the most preferences any pair has.
        assert tally(rule, 3, pairwise=m, tie_seed=b"seed").ballots == 4
        assert tally(rule, 4, pairwise=TENNESSEE_PAIRWISE, tie_seed=b"seed").ballots == 100


# -- no preferences -------------------------------------------------------------


@pytest.mark.parametrize("rule", RULES)
@pytest.mark.parametrize("ballots", [[], [()], [(), (), ()]])
def test_no_preferences_no_winner(rule, ballots):
    for n in (2, 4):
        for seed in SEEDS:
            result = tally(rule, n, rankings=ballots, tie_seed=seed)
            assert result.winner is None and result.ranking == ()
            assert result.tie_broken is False  # a winner is never drawn from the seed alone
            assert result.ballots == len(ballots)
            assert result.condorcet_winner is None and result.irv_winner is None and result.winners_agree is None
            assert result.pairwise == ((0,) * n,) * n
            assert result.details["irv"]["tie_broken"] is False
            assert result.to_obj() == tally(rule, n, rankings=ballots, tie_seed=b"another").to_obj()
            if rule in MATRIX_RULES:
                blind = tally(rule, n, pairwise=[[0] * n] * n, tie_seed=seed)
                assert blind.winner is None and blind.ranking == () and blind.ballots == 0
                assert blind.tie_broken is False


# -- ties -----------------------------------------------------------------------


@pytest.mark.parametrize("rule", RULES)
def test_exact_ties_are_resolved_by_the_seed_and_change_with_it(rule):
    two_way = [(0, 1), (1, 0)]
    winners_two, winners_three = set(), set()
    for seed in SEEDS + [bytes([s]) for s in range(32)]:
        result = tally(rule, 2, rankings=two_way, tie_seed=seed)
        assert result.winner == tie_order(2, seed)[0] and result.ranking == tie_order(2, seed)
        assert result.tie_broken is True
        assert result.condorcet_winner is None
        winners_two.add(result.winner)

        result = tally(rule, 3, rankings=CYCLE_3, tie_seed=seed)
        assert result.tie_broken is True and result.winner in (0, 1, 2)
        assert sorted(result.ranking) == [0, 1, 2] and result.ranking[0] == result.winner
        assert tally(rule, 3, rankings=CYCLE_3, tie_seed=seed) == result  # same seed, same answer
        winners_three.add(result.winner)
    assert winners_two == {0, 1} and winners_three == {0, 1, 2}


def test_three_way_tie_per_rule():
    # CYCLE_3: 0 beats 1, 1 beats 2, 2 beats 0, each 2 to 1, and everything else is level.
    beats = {0: 1, 1: 2, 2: 0}
    for seed in SEEDS:
        order = tie_order(3, seed)
        # Score rules and Schulze have nothing to go on: the ranking is the tie-break order.
        for rule in ("schulze", "minimax", "copeland", "borda"):
            assert tally(rule, 3, rankings=CYCLE_3, tie_seed=seed).ranking == order, rule
        # Instant runoff eliminates the last in the order; that ballot's second
        # choice is the candidate its first choice beats, who then wins 2 to 1.
        out = order[2]
        winner = beats[out]
        (other,) = set(order) - {out, winner}
        for rule in ("irv", "condorcet_irv"):
            assert tally(rule, 3, rankings=CYCLE_3, tie_seed=seed).ranking == (winner, other, out), rule
        # Ranked pairs locks the victory of the most favoured candidate first, then
        # that of the next; the third victory closes the cycle and is dropped.
        ranking = tally("ranked_pairs", 3, rankings=CYCLE_3, tie_seed=seed).ranking
        first, second = order[0], order[1]
        if beats[first] == second:  # e.g. order 0,1,2: lock 0>1 then 1>2
            assert ranking == (first, second, beats[second])
        else:  # e.g. order 0,2,1: lock 0>1 then 2>0
            assert ranking == (second, first, beats[first])


def test_the_seed_only_matters_when_tie_broken_says_so():
    rng = rng_for("seed-independence")
    clean = broken = 0
    for trial in range(350):
        n = rng.randint(2, 6)
        ballots = random_profile(rng, n, rng.randint(0, 24), truncate=trial % 3 != 0)
        m = pairwise_matrix(ballots, n)
        for rule in RULES:
            results = [tally(rule, n, rankings=ballots, tie_seed=seed) for seed in SEEDS]
            first = results[0]
            # Whether a tie had to be broken is a fact about the ballots, not the seed.
            assert len({r.tie_broken for r in results}) == 1
            assert len({r.details["irv"]["tie_broken"] for r in results}) == 1
            # These never depend on the seed.
            assert all((r.pairwise, r.condorcet_winner, r.ballots) == (first.pairwise, first.condorcet_winner, first.ballots)
                       for r in results)
            if not first.tie_broken:
                clean += 1
                assert all((r.winner, r.ranking) == (first.winner, first.ranking) for r in results), rule
                own = [{k: v for k, v in r.details.items() if k != "irv"} for r in results]
                assert all(d == own[0] for d in own), rule
                if not first.details["irv"]["tie_broken"]:
                    assert all(r.to_obj() == first.to_obj() for r in results), rule
            else:
                broken += 1
            if len({r.winner for r in results}) > 1 or len({r.ranking for r in results}) > 1:
                assert first.tie_broken, rule
            if rule in MATRIX_RULES:
                blind = [tally(rule, n, pairwise=m, tie_seed=seed) for seed in SEEDS]
                assert len({r.tie_broken for r in blind}) == 1
                if not blind[0].tie_broken:
                    assert all(r.to_obj() == blind[0].to_obj() for r in blind), rule
    assert clean > 500 and broken > 500


def test_winner_tie_broken_is_narrower_than_tie_broken():
    # 0 beats everybody 3-0; 1, 2 and 3 beat one another in a perfect cycle.
    ballots = [(0, 1, 2, 3), (0, 2, 3, 1), (0, 3, 1, 2)]
    for rule in RULES:
        rankings = set()
        for seed in SEEDS + [bytes([s]) for s in range(16)]:
            result = tally(rule, 4, rankings=ballots, tie_seed=seed)
            assert result.winner == 0 and result.condorcet_winner == 0
            assert result.tie_broken is True  # the order of 1, 2 and 3 is seeded ...
            assert result.details["winner_tie_broken"] is False  # ... the winner is not
            rankings.add(result.ranking)
        assert len(rankings) > 1, rule

    # A Condorcet winner (the centre) while instant runoff starts with a three-way tie.
    squeeze = [(0, 1, 2)] * 3 + [(2, 1, 0)] * 3 + [(1, 0, 2)] * 2 + [(1, 2, 0)]
    runoff_winners = set()
    for seed in SEEDS + [bytes([s]) for s in range(16)]:
        default = tally("condorcet_irv", 3, rankings=squeeze, tie_seed=seed)
        assert default.winner == 1 and default.details["method"] == "condorcet"
        assert default.details["winner_tie_broken"] is False
        assert default.details["irv"]["winner_tie_broken"] is True  # the runoff itself hangs on the seed
        runoff = tally("irv", 3, rankings=squeeze, tie_seed=seed)
        assert runoff.details["winner_tie_broken"] is True and runoff.tie_broken is True
        runoff_winners.add(runoff.winner)
    assert len(runoff_winners) > 1


def test_winner_tie_broken_guarantee_on_random_profiles():
    rng = rng_for("winner-tie")
    quiet = loud = narrower = 0
    for trial in range(300):
        n = rng.randint(2, 6)
        ballots = random_profile(rng, n, rng.randint(0, 24), truncate=trial % 3 != 0)
        m = pairwise_matrix(ballots, n)
        for rule in RULES:
            results = [tally(rule, n, rankings=ballots, tie_seed=seed) for seed in SEEDS]
            first = results[0]
            flag = first.details["winner_tie_broken"]
            assert type(flag) is bool
            assert all(r.details["winner_tie_broken"] is flag for r in results)  # a fact about the ballots
            assert first.tie_broken or not flag  # narrower, never wider
            if not flag:
                quiet += 1
                assert len({r.winner for r in results}) == 1, rule
            else:
                loud += 1
            narrower += first.tie_broken and not flag
            if len({r.winner for r in results}) > 1:
                assert flag, rule
            if rule in MATRIX_RULES:
                blind = tally(rule, n, pairwise=m, tie_seed=SEEDS[trial % len(SEEDS)])
                assert blind.details["winner_tie_broken"] is flag
            if first.winner is None:
                assert flag is False
            # Exact for the rules with an explicit set of candidates level at the top.
            for r, seed in zip(results, SEEDS):
                level = r.details.get("leaders", r.details.get("potential_winners"))
                if level is not None and r.winner is not None:
                    assert flag is (len(level) > 1)
                    assert r.winner == min(level, key=tie_order(n, seed).index)
    assert quiet > 500 and loud > 100 and narrower > 100  # all three situations were exercised


# -- anonymity, neutrality, agreement between the two inputs --------------------


def test_ballot_order_never_matters():
    rng = rng_for("anonymity")
    for trial in range(200):
        n = rng.randint(2, 6)
        ballots = random_profile(rng, n, rng.randint(0, 30))
        shuffled = ballots[:]
        rng.shuffle(shuffled)
        seed = SEEDS[trial % len(SEEDS)]
        for rule in RULES:
            assert canonical_bytes(tally(rule, n, rankings=shuffled, tie_seed=seed).to_obj()) == canonical_bytes(
                tally(rule, n, rankings=ballots, tie_seed=seed).to_obj()
            ), rule
    for rule in RULES:
        expected = tally(rule, 5, rankings=SCHULZE_45, tie_seed=b"seed").to_obj()
        for _ in range(5):
            shuffled = SCHULZE_45[:]
            rng.shuffle(shuffled)
            assert tally(rule, 5, rankings=shuffled, tie_seed=b"seed").to_obj() == expected


def test_renaming_candidates_renames_the_result_when_no_tie_was_broken():
    rng = rng_for("neutrality-entry")
    checked = 0
    for trial in range(300):
        n = rng.randint(2, 6)
        ballots = random_profile(rng, n, rng.randint(1, 40), truncate=trial % 2 == 0)
        mapping = list(range(n))
        rng.shuffle(mapping)
        renamed = relabel(ballots, mapping)
        seed = SEEDS[trial % len(SEEDS)]
        for rule in RULES:
            result = tally(rule, n, rankings=ballots, tie_seed=seed)
            moved = tally(rule, n, rankings=renamed, tie_seed=seed)
            assert moved.tie_broken == result.tie_broken
            assert moved.ballots == result.ballots
            if result.tie_broken:
                continue
            checked += 1
            assert moved.ranking == tuple(mapping[c] for c in result.ranking), rule
            assert moved.winner == (None if result.winner is None else mapping[result.winner])
            assert moved.condorcet_winner == (
                None if result.condorcet_winner is None else mapping[result.condorcet_winner]
            )
    assert checked > 800


def test_matrix_rules_give_the_same_result_from_ballots_and_from_their_matrix():
    rng = rng_for("two-inputs")
    for trial in range(300):
        n = rng.randint(2, 7)
        ballots = random_profile(rng, n, rng.randint(0, 20))
        m = pairwise_matrix(ballots, n)
        seed = SEEDS[trial % len(SEEDS)]
        for rule in MATRIX_RULES:
            opened = tally(rule, n, rankings=ballots, tie_seed=seed)
            blind = tally(rule, n, pairwise=m, tie_seed=seed)
            assert (opened.winner, opened.ranking, opened.tie_broken) == (blind.winner, blind.ranking, blind.tie_broken)
            assert opened.pairwise == blind.pairwise == tuple(map(tuple, m))
            assert opened.condorcet_winner == blind.condorcet_winner
            assert {k: v for k, v in opened.details.items() if k != "irv"} == blind.details
            assert blind.ballots <= opened.ballots
            assert blind.irv_winner is None and blind.winners_agree is None


def test_every_result_reports_both_winners():
    rng = rng_for("both-winners")
    agree = differ = 0
    for trial in range(300):
        n = rng.randint(2, 6)
        ballots = random_profile(rng, n, rng.randint(1, 25), truncate=False)
        seed = SEEDS[trial % len(SEEDS)]
        reference = tally("irv", n, rankings=ballots, tie_seed=seed)
        for rule in RULES:
            result = tally(rule, n, rankings=ballots, tie_seed=seed)
            assert result.irv_winner == reference.winner
            assert result.details["irv"] == reference.details["irv"]
            assert result.condorcet_winner == reference.condorcet_winner
            if result.condorcet_winner is None:
                assert result.winners_agree is None
            else:
                assert result.winners_agree is (result.condorcet_winner == result.irv_winner)
            if rule == "condorcet_irv":
                expected = result.irv_winner if result.condorcet_winner is None else result.condorcet_winner
                assert result.winner == expected
        agree += reference.winners_agree is True
        differ += reference.winners_agree is False
    assert agree > 50 and differ > 5


# -- limits ---------------------------------------------------------------------


def test_largest_counts_still_encode():
    # Every one of MAX_BALLOTS voters ranks 64 candidates in index order: the
    # largest numbers a result can contain (Borda: 63 * 2**40) are safe integers.
    top = [[MAX_BALLOTS if i < j else 0 for j in range(64)] for i in range(64)]
    for rule in MATRIX_RULES:
        result = tally(rule, 64, pairwise=top, tie_seed=b"seed")
        assert result.winner == 0 and result.ballots == MAX_BALLOTS
        assert result.details["winner_tie_broken"] is False
        if rule == "minimax":
            # Everybody but the winner has the same worst defeat (unanimous), so
            # minimax can order them only by the seed.
            assert result.details["scores"] == [0] + [MAX_BALLOTS] * 63 and result.tie_broken is True
            assert result.ranking == (0, *(c for c in tie_order(64, b"seed") if c != 0))
        else:
            assert result.ranking == tuple(range(64)) and result.tie_broken is False
        assert canonical_loads(canonical_bytes(result.to_obj())) == result.to_obj()
    assert tally("borda", 64, pairwise=top, tie_seed=b"seed").details["scores"][0] == 63 * MAX_BALLOTS
    top[0][1] += 1
    with pytest.raises(TallyError):
        tally("borda", 64, pairwise=top, tie_seed=b"seed")


def test_too_many_ballots(monkeypatch):
    import medivote.tally.ballots as ballots_module

    monkeypatch.setattr(ballots_module, "MAX_BALLOTS", 3)
    assert tally("irv", 2, rankings=[(0, 1)] * 3, tie_seed=b"seed").ballots == 3
    with pytest.raises(TallyError):
        tally("irv", 2, rankings=[(0, 1)] * 4, tie_seed=b"seed")


def test_to_obj_refuses_non_string_keys():
    result = tally("borda", 2, rankings=[(0, 1)], tie_seed=b"seed")
    with pytest.raises(TallyError):
        dataclasses.replace(result, details={1: "x"}).to_obj()
    with pytest.raises(TallyError):
        dataclasses.replace(result, details={"nested": {None: 1}}).to_obj()


# -- size -----------------------------------------------------------------------


def test_sixty_four_candidates():
    rng = rng_for("sixty-four")
    ballots = random_profile(rng, 64, 120)
    m = pairwise_matrix(ballots, 64)
    for rule in RULES:
        result = tally(rule, 64, rankings=ballots, tie_seed=b"seed")
        assert sorted(result.ranking) == list(range(64)) and result.ranking[0] == result.winner
        canonical_bytes(result.to_obj())
        if rule in MATRIX_RULES:
            blind = tally(rule, 64, pairwise=m, tie_seed=b"seed")
            assert (blind.winner, blind.ranking) == (result.winner, result.ranking)
    with pytest.raises(TallyError):
        tally("irv", 65, rankings=[], tie_seed=b"seed")
