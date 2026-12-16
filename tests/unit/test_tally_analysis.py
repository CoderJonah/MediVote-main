"""compare_rules, single_peaked_report and the margins: hand-checked profiles, properties, hostile input."""

from dataclasses import replace
from itertools import combinations, permutations

import pytest

from medivote.errors import TallyError
from medivote.tally import (
    DEFAULT_RULE,
    RULES,
    TallyResult,
    condorcet_winner,
    is_single_peaked,
    median_peak,
    pairwise_matrix,
    tally,
    tie_order,
)
from medivote.tally import analysis
from medivote.tally.analysis import (
    AGREEMENTS,
    EliminationMargin,
    PairMargin,
    RoundTie,
    RuleComparison,
    RuleWinner,
    SinglePeakedReport,
    TieReport,
    Transfer,
    WinnerAgreement,
    WinnerGroup,
    compare_rules,
    condorcet_loser,
    irv_rounds,
    irv_ties,
    irv_transfers,
    margin_summary,
    result_margins,
    single_peaked_report,
    tie_report,
    winner_agreement,
)

from .test_tally_support import (
    SEEDS,
    naive_condorcet_winner,
    naive_pairwise,
    random_profile,
    random_single_peaked_profile,
    reference_tie_order,
    rng_for,
)

A, B, C, D, E = range(5)
SEED = b"analysis-seed"

# Seven voters, four candidates.  Head to head A beats B, C and D 4-3 each; B beats C 7-0; D beats B and
# C 4-3 each.  Instant runoff: first choices A 1, B 3, C 0, D 3; C goes, then A (1), whose ballot moves to D;
# D beats B 4-3.  Borda: A 6+3+3 = 12, B 3+9+1 = 13, C 0+6+0 = 6, D 9+0+2 = 11.
# So the Condorcet winner is A, instant runoff elects D and the Borda count elects B.
THREE_WAY = [(D, A, B, C)] * 3 + [(B, C, A, D)] * 3 + [(A, D, B, C)]

# docs/TALLY_RULES.md, section 4 (Lippman): Elle - Don - Key.
CENTRE_SQUEEZE = [(0, 1, 2)] * 342 + [(1, 2, 0)] * 214 + [(2, 1, 0)] * 298

CYCLE = [(A, B, C)] * 4 + [(B, C, A)] * 3 + [(C, A, B)] * 2  # A>B 6-3, B>C 7-2, C>A 5-4

SEED_TIE = [(A,)] * 4 + [(B, C)] * 3 + [(C, B)] * 3  # docs 3.1: B and C tie for last

BULLETS = [(C,)] * 5 + [(A, B, C)] * 3 + [(B, A, C)] * 3  # docs 3.7: Borda elects the Condorcet loser C

# docs 3.2: condorcet_irv elects D, outside the Smith set {A, B, C}.
OUTSIDE_SMITH = (
    [(D, A, B, C, E)] * 7 + [(E, B, C, A, D)] * 8 + [(C, A, B, D, E)] * 3 + [(A, B, C, E, D)] * 2 + [(B, C, A, D, E)]
)

# docs 3.5: minimax elects L (index 3), who loses to everyone.
MINIMAX_LOSER = (
    [(0, 1, 2, 3)] + [(0, 1, 3, 2)] + [(1, 2, 0, 3)] * 3 + [(2, 3, 0, 1)] + [(3, 0, 1, 2)] + [(3, 2, 0, 1)] * 2
)


def winners(comparison):
    return {entry.rule: entry.winner for entry in comparison.rules}


def brute_smith(m):
    n = len(m)
    for size in range(1, n + 1):
        for members in combinations(range(n), size):
            if all(m[i][j] > m[j][i] for i in members for j in range(n) if j not in members):
                return members
    raise AssertionError("no dominating set")


def brute_loser(m):
    n = len(m)
    found = [i for i in range(n) if all(m[j][i] > m[i][j] for j in range(n) if j != i)]
    return found[0] if found else None


# -- compare_rules: hand-checked ---------------------------------------------


def test_irv_borda_and_condorcet_winner_all_differ():
    assert pairwise_matrix(THREE_WAY, 4) == [[0, 4, 4, 4], [3, 0, 7, 3], [3, 0, 0, 3], [3, 4, 4, 0]]
    comparison = compare_rules(4, rankings=THREE_WAY, tie_seed=SEED)
    assert winners(comparison) == {
        "condorcet_irv": A,
        "irv": D,
        "ranked_pairs": A,
        "schulze": A,
        "minimax": A,
        "copeland": A,
        "borda": B,
    }
    assert comparison.groups == (
        WinnerGroup(A, ("condorcet_irv", "ranked_pairs", "schulze", "minimax", "copeland")),
        WinnerGroup(D, ("irv",)),
        WinnerGroup(B, ("borda",)),
    )
    assert comparison.rules_agree is False
    assert comparison.condorcet_winner == A
    assert comparison.condorcet_loser == C
    assert comparison.smith_set == (A,)
    assert (comparison.default_rule, comparison.default_winner, comparison.default_in_smith_set) == (
        DEFAULT_RULE,
        A,
        True,
    )
    assert comparison.unavailable == () and comparison.source == "rankings"
    assert not any(entry.winner_tie_broken for entry in comparison.rules)
    for seed in SEEDS:  # no tie anywhere: the seed changes nothing
        assert compare_rules(4, rankings=THREE_WAY, tie_seed=seed) == comparison


def test_centre_squeeze_only_instant_runoff_differs():
    comparison = compare_rules(3, rankings=CENTRE_SQUEEZE, tie_seed=SEED)
    assert winners(comparison)["irv"] == 2
    assert {w for rule, w in winners(comparison).items() if rule != "irv"} == {1}
    assert (comparison.condorcet_winner, comparison.condorcet_loser, comparison.smith_set) == (1, 0, (1,))


def test_cycle_has_no_condorcet_winner_or_loser_and_a_full_smith_set():
    comparison = compare_rules(3, rankings=CYCLE, tie_seed=SEED)
    assert comparison.pairwise == ((0, 6, 4), (3, 0, 7), (5, 2, 0))
    assert comparison.condorcet_winner is None and comparison.condorcet_loser is None
    assert comparison.smith_set == (A, B, C)
    assert comparison.default_in_smith_set is True
    got = winners(comparison)
    # Instant runoff: C (2 first choices) goes, A beats B 6-3.  Strongest defeat to drop is C over A (5).
    assert got["irv"] == got["condorcet_irv"] == got["ranked_pairs"] == got["schulze"] == got["minimax"] == A
    # Copeland: everybody wins one and loses one, so the seed decides.
    assert comparison.winner_under("copeland").winner_tie_broken is True
    assert got["copeland"] == tie_order(3, SEED)[0]
    assert comparison.rules_agree is (len({w for w in got.values()}) == 1)


def test_a_tie_broken_by_the_seed_is_reported_and_follows_the_seed():
    seen = set()
    for seed in SEEDS:
        comparison = compare_rules(3, rankings=SEED_TIE, tie_seed=seed)
        order = tie_order(3, seed)
        favoured = B if order.index(B) < order.index(C) else C
        entry = comparison.winner_under("irv")
        assert (entry.winner, entry.winner_tie_broken) == (favoured, True)
        assert comparison.winner_under("condorcet_irv") == RuleWinner("condorcet_irv", favoured, True)
        # B and C tie 3-3 and both beat A 6-4: A loses to everyone, nobody beats everyone.
        assert (comparison.condorcet_winner, comparison.condorcet_loser, comparison.smith_set) == (None, A, (B, C))
        seen.add(favoured)
    assert seen == {B, C}


def test_truncated_ballots_borda_elects_the_condorcet_loser():
    comparison = compare_rules(3, rankings=BULLETS, tie_seed=SEED)
    assert comparison.pairwise == ((0, 3, 6), (3, 0, 6), (5, 5, 0))
    assert comparison.condorcet_loser == C and comparison.condorcet_winner is None
    assert comparison.smith_set == (A, B)
    assert comparison.winner_under("borda") == RuleWinner("borda", C, False)  # 10 points against 9 and 9
    assert comparison.default_winner in (A, B) and comparison.default_in_smith_set is True
    assert comparison.rules_agree is False


def test_default_rule_can_elect_outside_the_smith_set_and_the_comparison_says_so():
    comparison = compare_rules(5, rankings=OUTSIDE_SMITH, tie_seed=SEED)
    assert comparison.smith_set == (A, B, C)
    assert comparison.default_winner == D
    assert comparison.default_in_smith_set is False
    assert winners(comparison)["ranked_pairs"] in (A, B, C) and winners(comparison)["schulze"] in (A, B, C)


def test_minimax_electing_the_condorcet_loser_is_visible():
    comparison = compare_rules(4, rankings=MINIMAX_LOSER, tie_seed=SEED)
    assert comparison.condorcet_loser == 3
    assert winners(comparison)["minimax"] == 3
    assert 3 not in comparison.smith_set


def test_matrix_only_lists_the_ranking_rules_as_unavailable():
    matrix = pairwise_matrix(THREE_WAY, 4)
    comparison = compare_rules(4, pairwise=matrix, tie_seed=SEED)
    assert comparison.source == "pairwise"
    assert comparison.unavailable == ("condorcet_irv", "irv")
    assert [entry.rule for entry in comparison.rules] == ["ranked_pairs", "schulze", "minimax", "copeland", "borda"]
    assert comparison.default_winner is None and comparison.default_in_smith_set is None
    assert comparison.winner_under("irv") is None
    full = compare_rules(4, rankings=THREE_WAY, tie_seed=SEED)
    assert [e for e in full.rules if e.rule in winners(comparison)] == list(comparison.rules)
    assert (comparison.condorcet_winner, comparison.condorcet_loser, comparison.smith_set) == (A, C, (A,))


def test_no_preferences_means_no_winner_under_any_rule():
    comparison = compare_rules(3, rankings=[(), ()], tie_seed=SEED)
    assert comparison.groups == (WinnerGroup(None, RULES),)
    assert comparison.rules_agree is True
    assert comparison.smith_set == (0, 1, 2)
    assert comparison.default_winner is None and comparison.default_in_smith_set is None


# -- compare_rules: properties ------------------------------------------------


@pytest.mark.parametrize("n", [2, 3, 4, 5, 7])
def test_random_profiles_properties(n):
    rng = rng_for(f"analysis-random-{n}")
    with_winner = without_winner = 0
    for trial in range(120):
        rankings = random_profile(rng, n, rng.randint(0, 12))
        seed = SEEDS[trial % len(SEEDS)]
        comparison = compare_rules(n, rankings=rankings, tie_seed=seed)
        m = pairwise_matrix(rankings, n)
        assert [list(row) for row in comparison.pairwise] == m
        # Every winner is the package's own.
        for rule in RULES:
            assert comparison.winner_under(rule).winner == tally(rule, n, rankings=rankings, tie_seed=seed).winner
        # The groups partition the rules.
        assert sorted(rule for group in comparison.groups for rule in group.rules) == sorted(RULES)
        assert len({group.winner for group in comparison.groups}) == len(comparison.groups)
        # Condorcet winner, loser and Smith set against brute force.
        champion = condorcet_winner(m)
        assert comparison.condorcet_winner == champion
        assert comparison.condorcet_loser == brute_loser(m) == condorcet_loser(m)
        assert comparison.smith_set == brute_smith(m)
        if champion is not None:
            with_winner += 1
            assert champion in comparison.smith_set
        else:
            without_winner += 1
        assert (len(comparison.smith_set) == 1) == (champion is not None)
        if comparison.condorcet_loser is not None:
            assert comparison.condorcet_loser not in comparison.smith_set
            assert comparison.condorcet_loser != champion
        if comparison.default_winner is not None:
            assert comparison.default_in_smith_set == (comparison.default_winner in comparison.smith_set)
        # From the matrix alone, the matrix rules give the same answers.
        from_matrix = compare_rules(n, pairwise=m, tie_seed=seed)
        assert all(entry == comparison.winner_under(entry.rule) for entry in from_matrix.rules)
    assert with_winner > 10 and (without_winner > 10 or n == 2)


def test_comparison_is_deterministic_and_ignores_ballot_order():
    rng = rng_for("analysis-determinism")
    for _ in range(40):
        rankings = random_profile(rng, 5, 15)
        first = compare_rules(5, rankings=rankings, tie_seed=SEED)
        shuffled = list(rankings)
        rng.shuffle(shuffled)
        again = compare_rules(5, rankings=[list(r) for r in shuffled], tie_seed=SEED)
        assert first == again and first.to_obj() == again.to_obj()
        assert single_peaked_report(5, rankings) == single_peaked_report(5, shuffled)
        assert margin_summary(5, rankings=rankings, tie_seed=SEED) == margin_summary(
            5, rankings=shuffled, tie_seed=SEED
        )


def test_to_obj_is_json_ready():
    import json

    for value in (
        compare_rules(4, rankings=THREE_WAY, tie_seed=SEED),
        single_peaked_report(4, THREE_WAY),
        single_peaked_report(3, CYCLE),
        margin_summary(4, rankings=THREE_WAY, tie_seed=SEED),
    ):
        obj = value.to_obj()
        assert json.loads(json.dumps(obj)) == obj
        assert "." not in json.dumps(obj)  # no floats


# -- single_peaked_report -----------------------------------------------------


def test_three_way_profile_is_single_peaked_and_the_median_voter_is_the_condorcet_winner():
    report = single_peaked_report(4, THREE_WAY)
    assert report.single_peaked is True and report.search == "exact"
    assert report.axis in ((C, B, A, D), (D, A, B, C))
    assert is_single_peaked(THREE_WAY, 4, report.axis)
    assert [report.peak_counts[report.axis.index(c)] for c in (A, B, C, D)] == [1, 3, 0, 3]
    # Seven voters along the line: B B B A D D D.  The fourth is the A voter.
    assert report.median_peaks == (A,) and report.median_peak == A
    assert report.condorcet_winner == A
    assert (report.prediction, report.matches_theorem) == ("condorcet_winner", True)
    assert (report.ballots, report.complete_ballots, report.fitting_ballots) == (7, 7, 7)


def test_even_number_of_voters_shared_and_split_medians():
    shared = single_peaked_report(3, CENTRE_SQUEEZE)  # voters 427 and 428 of 854 both favour Don
    assert shared.axis in ((0, 1, 2), (2, 1, 0))
    assert shared.median_peaks == (1,) and shared.median_peak == 1
    assert (shared.prediction, shared.matches_theorem, shared.condorcet_winner) == ("condorcet_winner", True, 1)
    split = single_peaked_report(3, [(A, B, C), (C, B, A)])  # the smallest case in the docs: every pair ties
    assert split.single_peaked is True
    assert sorted(split.median_peaks) == [A, C] and split.median_peak is None
    assert (split.prediction, split.matches_theorem, split.condorcet_winner) == ("no_condorcet_winner", True, None)
    # The lower median comes first along the reported axis.
    assert split.median_peaks == (split.axis[0], split.axis[2])


def test_cycle_is_not_single_peaked_and_the_best_axis_is_found_by_trying_all():
    report = single_peaked_report(3, CYCLE)
    assert report.single_peaked is False
    # B in the middle fits A>B>C (4) and B>C>A (3); C in the middle fits 5, A in the middle 6.
    assert (report.axis, report.fitting_ballots, report.search, report.axes_tried) == ((A, B, C), 7, "exhaustive", 3)
    assert report.peak_counts == () and report.median_peaks == () and report.median_peak is None
    assert (report.prediction, report.matches_theorem) == ("none", None)


def test_truncated_ballots_are_counted_and_set_aside():
    report = single_peaked_report(3, BULLETS)
    assert (report.ballots, report.complete_ballots) == (11, 6)
    assert report.single_peaked is True and report.axis[1] != C  # A>B>C and B>A>C: C is at an end
    assert sorted(report.median_peaks) == [A, B] and report.median_peak is None
    assert report.condorcet_winner is None  # of the six complete ballots: A and B tie 3-3
    assert (report.prediction, report.matches_theorem) == ("no_condorcet_winner", True)
    nothing = single_peaked_report(3, [(A,), (), (B, C)])
    assert (nothing.ballots, nothing.complete_ballots, nothing.single_peaked) == (3, 0, True)
    assert (nothing.median_peaks, nothing.prediction, nothing.matches_theorem) == ((), "none", None)
    assert nothing.peak_counts == (0, 0, 0)


@pytest.mark.parametrize("n", [2, 3, 4, 5, 6, 8])
def test_median_voter_theorem_on_random_single_peaked_profiles(n):
    """The theorem must hold; any profile where the package disagrees is listed, not hidden."""
    rng = rng_for(f"analysis-theorem-{n}")
    disagreements = []
    odd = even_shared = even_split = 0
    for _ in range(150):
        voters = rng.randint(1, 15)
        axis, rankings = random_single_peaked_profile(rng, n, voters)
        report = single_peaked_report(n, rankings)
        assert report.single_peaked is True
        assert is_single_peaked(rankings, n, report.axis)
        assert sum(report.peak_counts) == voters == report.fitting_ballots
        assert report.median_peak == median_peak(rankings, report.axis)
        champion = condorcet_winner(pairwise_matrix(rankings, n))
        assert report.condorcet_winner == champion
        if voters % 2 == 1:
            odd += 1
            assert len(report.median_peaks) == 1 and report.prediction == "condorcet_winner"
            expected = report.median_peak == champion
        elif report.median_peak is not None:
            even_shared += 1
            expected = report.median_peak == champion
        else:
            even_split += 1
            assert len(report.median_peaks) == 2 and report.prediction == "no_condorcet_winner"
            expected = champion is None
        assert report.matches_theorem is expected
        if not expected:
            disagreements.append((rankings, report.to_obj()))
        # The Condorcet rules then all elect the median voter's first choice.
        if report.median_peak is not None:
            comparison = compare_rules(n, rankings=rankings, tie_seed=SEED)
            for rule in ("condorcet_irv", "ranked_pairs", "schulze", "minimax", "copeland"):
                assert comparison.winner_under(rule).winner == report.median_peak
            assert comparison.smith_set == (report.median_peak,)
    assert disagreements == []
    assert odd > 20 and even_shared > 5 and (even_split > 5 or n == 2 and even_split > 0)


@pytest.mark.parametrize("n", [3, 4, 5])
def test_best_axis_matches_brute_force_when_not_single_peaked(n):
    rng = rng_for(f"analysis-axis-{n}")
    checked = 0
    for _ in range(60):
        rankings = random_profile(rng, n, rng.randint(2, 10), truncate=False)
        report = single_peaked_report(n, rankings)
        fits = {
            axis: sum(1 for r in rankings if is_single_peaked([r], n, axis))
            for axis in permutations(range(n))
            if axis[0] < axis[-1]
        }
        assert report.fitting_ballots == sum(1 for r in rankings if is_single_peaked([r], n, report.axis))
        if report.single_peaked:
            assert report.fitting_ballots == len(rankings)
            continue
        checked += 1
        assert report.search == "exhaustive" and report.axes_tried == len(fits)
        assert report.fitting_ballots == max(fits.values()) < len(rankings)
        assert report.axis == min(axis for axis, fit in fits.items() if fit == max(fits.values()))
    assert checked > 10


def test_greedy_search_is_used_beyond_the_bound_and_gives_a_lower_bound(monkeypatch):
    rng = rng_for("analysis-greedy")
    for _ in range(40):
        rankings = random_profile(rng, 5, rng.randint(3, 12), truncate=False)
        exact = single_peaked_report(5, rankings)
        if exact.single_peaked:
            continue
        monkeypatch.setattr(analysis, "EXHAUSTIVE_WORK", 0)
        greedy = single_peaked_report(5, rankings)
        monkeypatch.undo()
        assert greedy.search == "greedy" and greedy.single_peaked is False
        assert greedy.fitting_ballots == sum(1 for r in rankings if is_single_peaked([r], 5, greedy.axis))
        most_common = max(rankings.count(r) for r in set(rankings))
        assert most_common <= greedy.fitting_ballots <= exact.fitting_ballots
    # Nine candidates: 181440 axes is past the bound whatever the ballots are.
    wide = [tuple(range(9)), (4, 0, 8, 1, 7, 2, 6, 3, 5), (8, 7, 6, 5, 4, 3, 2, 1, 0)]
    report = single_peaked_report(9, wide)
    assert (report.single_peaked, report.search, report.fitting_ballots) == (False, "greedy", 2)


# -- margins ------------------------------------------------------------------


def test_margins_of_the_centre_squeeze():
    summary = margin_summary(3, rankings=CENTRE_SQUEEZE, tie_seed=SEED)
    assert summary.closest_contests == (
        PairMargin(1, 0, 512, 342),
        PairMargin(2, 0, 512, 342),
        PairMargin(1, 2, 556, 298),
    )
    assert [pair.margin for pair in summary.closest_contests] == [170, 170, 258]
    assert summary.closest_elimination == EliminationMargin(1, 1, 214, 2, 298, "none")
    assert summary.closest_elimination.gap == 84
    assert margin_summary(3, rankings=CENTRE_SQUEEZE, tie_seed=SEED, limit=1).closest_contests == (
        PairMargin(1, 0, 512, 342),
    )
    assert margin_summary(3, rankings=CENTRE_SQUEEZE, tie_seed=SEED, limit=0).closest_contests == ()


def test_margins_of_the_three_way_profile_and_of_a_matrix():
    summary = margin_summary(4, rankings=THREE_WAY, tie_seed=SEED, limit=2)
    assert summary.closest_contests == (PairMargin(A, B, 4, 3), PairMargin(A, C, 4, 3))
    # Round 1: C (0) goes while A has 1.  Round 2: A (1) goes while B and D have 3.
    assert summary.closest_elimination == EliminationMargin(1, C, 0, A, 1, "none")
    from_matrix = margin_summary(4, pairwise=pairwise_matrix(THREE_WAY, 4), tie_seed=SEED, limit=2)
    assert from_matrix.closest_contests == summary.closest_contests
    assert from_matrix.closest_elimination is None


def test_margins_show_a_tied_contest_and_a_tied_elimination():
    summary = margin_summary(3, rankings=SEED_TIE, tie_seed=SEED)
    assert summary.closest_contests[0] == PairMargin(B, C, 3, 3)
    assert summary.closest_contests[0].margin == 0
    closest = summary.closest_elimination
    assert (closest.round, closest.gap, closest.tie_break) == (1, 0, "seed")
    assert {closest.eliminated, closest.survivor} == {B, C}


def test_eliminations_among_candidates_without_votes_are_not_called_close():
    # C and D have no votes at all; A beats B 3-2 in round 1 already... so make nobody reach a majority first.
    rankings = [(A,)] * 2 + [(B,)] * 2 + [(E, A)] * 1
    result = tally("irv", 5, rankings=rankings, tie_seed=SEED)
    rounds = irv_rounds(result)
    assert [r["counts"][r["eliminated"]] for r in rounds if r["eliminated"] is not None][:2] == [0, 0]
    closest = result_margins(result).closest_elimination
    assert closest is not None and closest.survivor_votes > 0
    assert (closest.eliminated, closest.eliminated_votes) == (E, 1)


def test_result_margins_agree_with_margin_summary_and_cover_every_pair():
    rng = rng_for("analysis-margins")
    for _ in range(60):
        n = rng.randint(2, 5)
        rankings = random_profile(rng, n, rng.randint(0, 12))
        result = tally(DEFAULT_RULE, n, rankings=rankings, tie_seed=SEED)
        summary = result_margins(result, limit=64)
        assert summary == margin_summary(n, rankings=rankings, tie_seed=SEED, limit=64)
        m = result.pairwise
        assert len(summary.closest_contests) == n * (n - 1) // 2
        margins = [pair.margin for pair in summary.closest_contests]
        assert margins == sorted(margins) and all(value >= 0 for value in margins)
        for pair in summary.closest_contests:
            assert (m[pair.leader][pair.trailer], m[pair.trailer][pair.leader]) == (
                pair.leader_votes,
                pair.trailer_votes,
            )
        closest = summary.closest_elimination
        if closest is not None:
            entry = irv_rounds(result)[closest.round - 1]
            assert entry["eliminated"] == closest.eliminated
            assert closest.gap == min(
                v for c, v in enumerate(entry["counts"]) if v is not None and c != closest.eliminated
            ) - entry["counts"][closest.eliminated]


# -- hostile input ------------------------------------------------------------


@pytest.mark.parametrize("n", [True, 1, 65, "3", 3.0, None])
def test_bad_candidate_counts_are_refused(n):
    with pytest.raises(TallyError):
        compare_rules(n, rankings=[], tie_seed=SEED)
    with pytest.raises(TallyError):
        single_peaked_report(n, [])
    with pytest.raises(TallyError):
        margin_summary(n, rankings=[], tie_seed=SEED)


@pytest.mark.parametrize(
    "rankings",
    [None, "abc", [(0, 0)], [(3,)], [(-1,)], [(True, 0)], ["01"], [0, 1], [(0.0, 1)], {(0, 1): 2}],
)
def test_bad_rankings_are_refused(rankings):
    with pytest.raises(TallyError):
        compare_rules(3, rankings=rankings, tie_seed=SEED)
    with pytest.raises(TallyError):
        single_peaked_report(3, rankings)
    with pytest.raises(TallyError):
        margin_summary(3, rankings=rankings, tie_seed=SEED)


def test_seed_and_argument_rules_are_those_of_tally():
    for call in (compare_rules, margin_summary):
        with pytest.raises(TallyError):
            call(3, rankings=CYCLE, tie_seed=b"")
        with pytest.raises(TallyError):
            call(3, rankings=CYCLE, tie_seed="seed")
        with pytest.raises(TallyError):
            call(3, tie_seed=SEED)
        with pytest.raises(TallyError):
            call(3, rankings=CYCLE, pairwise=pairwise_matrix(CYCLE, 3), tie_seed=SEED)
        with pytest.raises(TypeError):
            call(3, rankings=CYCLE)  # the seed has no default
        assert call(3, rankings=CYCLE, tie_seed=b"", allow_unseeded=True) is not None
    with pytest.raises(TallyError):
        compare_rules(3, rankings=CYCLE, tie_seed=b"", allow_unseeded=1)


@pytest.mark.parametrize(
    "matrix",
    [
        [[0, 1], [1, 0]],  # wrong size
        [[0, 1, 1], [1, 0, 1], [1, 1, 1]],  # diagonal
        [[0, -1, 1], [1, 0, 1], [1, 1, 0]],
        [[0, True, 1], [1, 0, 1], [1, 1, 0]],
        [[0, 9, 0], [0, 0, 9], [9, 0, 0]],  # a perfect cycle: no set of rankings gives it
        "matrix",
    ],
)
def test_bad_matrices_are_refused(matrix):
    with pytest.raises(TallyError):
        compare_rules(3, pairwise=matrix, tie_seed=SEED)
    with pytest.raises(TallyError):
        margin_summary(3, pairwise=matrix, tie_seed=SEED)
    if len(matrix) != 2:  # the first case is a perfectly good matrix for two candidates
        with pytest.raises(TallyError):
            condorcet_loser(matrix)


@pytest.mark.parametrize("limit", [-1, 65, True, "3", None, 1.0])
def test_bad_limits_are_refused(limit):
    with pytest.raises(TallyError):
        margin_summary(3, rankings=CYCLE, tie_seed=SEED, limit=limit)
    with pytest.raises(TallyError):
        result_margins(tally("irv", 3, rankings=CYCLE, tie_seed=SEED), limit=limit)


def test_a_comparison_cannot_be_forged_with_inconsistent_fields():
    good = compare_rules(3, rankings=CYCLE, tie_seed=SEED)
    assert replace(good) == good
    bad_changes = [
        {"n_candidates": 2},
        {"n_candidates": True},
        {"source": "guess"},
        {"pairwise": [[0, 6, 4], [3, 0, 7], [5, 2, 0]]},
        {"pairwise": ((0, 9, 0), (0, 0, 9), (9, 0, 0))},
        {"rules": good.rules[:-1]},
        {"rules": good.rules + (RuleWinner("irv", 0, False),)},
        {"rules": (RuleWinner("plurality", 0, False),) + good.rules[1:]},
        {"rules": (RuleWinner("condorcet_irv", 7, False),) + good.rules[1:]},
        {"rules": (RuleWinner("condorcet_irv", 0, "no"),) + good.rules[1:]},
        {"rules": list(good.rules)},
        {"unavailable": ("irv",)},
        {"groups": good.groups[:1]},
        {"rules_agree": not good.rules_agree},
        {"condorcet_winner": 3},
        {"condorcet_loser": "A"},
        {"smith_set": ()},
        {"smith_set": (0, 0)},
        {"smith_set": [0, 1, 2]},
        {"default_rule": "plurality"},
        {"default_winner": -1},
        {"default_in_smith_set": 1},
    ]
    for change in bad_changes:
        with pytest.raises(TallyError):
            replace(good, **change)


def test_a_single_peaked_report_cannot_be_forged_with_inconsistent_fields():
    good = single_peaked_report(4, THREE_WAY)
    assert replace(good) == good
    bad_changes = [
        {"n_candidates": 65},
        {"ballots": -1},
        {"complete_ballots": 8},
        {"single_peaked": 1},
        {"axis": (0, 1, 2)},
        {"axis": (0, 1, 2, 2)},
        {"axis": [0, 1, 2, 3]},
        {"fitting_ballots": 8},
        {"search": "magic"},
        {"axes_tried": True},
        {"peak_counts": (7,)},
        {"peak_counts": (1, 1, 1, 1)},
        {"median_peaks": (0, 1, 2)},
        {"median_peaks": (9,)},
        {"median_peak": 4},
        {"condorcet_winner": "A"},
        {"prediction": "landslide"},
        {"matches_theorem": "yes"},
    ]
    for change in bad_changes:
        with pytest.raises(TallyError):
            replace(good, **change)


def test_irv_rounds_are_checked_strictly():
    result = tally("irv", 3, rankings=CENTRE_SQUEEZE, tie_seed=SEED)
    rounds = irv_rounds(result)
    assert [r["eliminated"] for r in rounds] == [1, None]
    assert irv_rounds(tally("borda", 3, pairwise=pairwise_matrix(CYCLE, 3), tie_seed=SEED)) is None

    def with_rounds(change):
        record = result.to_obj()["details"]["irv"]
        change(record["rounds"])
        return replace(result, details={**result.details, "irv": record})

    def swap_counts(rounds):
        rounds[0]["counts"] = [342, 214, 299]

    def extra_key(rounds):
        rounds[0]["note"] = "x"

    def wrong_number(rounds):
        rounds[1]["round"] = 3

    def revive(rounds):
        rounds[1]["counts"] = [342, 0, 512]

    def eliminate_absent(rounds):
        rounds.insert(1, dict(rounds[1], eliminated=1, round=2))
        rounds[2]["round"] = 3

    def no_last(rounds):
        rounds[1]["eliminated"] = 0

    def bad_tie(rounds):
        rounds[0]["tie_break"] = "coin"

    def bool_count(rounds):
        rounds[1]["counts"] = [True, None, 853]

    def too_many(rounds):
        rounds.extend(dict(rounds[1], round=k) for k in (3, 4))

    for change in (swap_counts, extra_key, wrong_number, revive, eliminate_absent, no_last, bad_tie, bool_count, too_many):
        with pytest.raises(TallyError):
            irv_rounds(with_rounds(change))
        with pytest.raises(TallyError):
            result_margins(with_rounds(change))
    for details in ({"irv": []}, {"irv": {"rounds": "none"}}, {"irv": {"rounds": []}}):
        with pytest.raises(TallyError):
            irv_rounds(replace(result, details=details))
    with pytest.raises(TallyError):
        irv_rounds("result")
    with pytest.raises(TallyError):
        result_margins(replace(result, pairwise=((0, 9, 0), (0, 0, 9), (9, 0, 0))))
    assert isinstance(result, TallyResult)


def test_report_classes_are_what_the_functions_return():
    assert isinstance(compare_rules(3, rankings=CYCLE, tie_seed=SEED), RuleComparison)
    assert isinstance(single_peaked_report(3, CYCLE), SinglePeakedReport)


# -- the single-peaked test: exact, bounded, and why truncated ballots are set aside ---------


@pytest.mark.parametrize("n", [3, 4, 5, 6])
def test_single_peaked_verdict_is_exact_against_every_axis(n):
    """Not a heuristic: the verdict equals "some axis fits every complete ballot", tried axis by axis."""
    rng = rng_for(f"analysis-exact-{n}")
    yes = no = 0
    for trial in range(80):
        if trial % 2:
            _, rankings = random_single_peaked_profile(rng, n, rng.randint(1, 8))
            if trial % 4 == 1:  # usually spoils it: one ballot from anywhere
                extra = list(range(n))
                rng.shuffle(extra)
                rankings = rankings + [tuple(extra)]
        else:
            rankings = random_profile(rng, n, rng.randint(1, 6), truncate=False)
        brute = any(is_single_peaked(rankings, n, axis) for axis in permutations(range(n)) if axis[0] < axis[-1])
        report = single_peaked_report(n, rankings)
        assert report.single_peaked is brute
        yes, no = yes + brute, no + (not brute)
        if brute:
            assert is_single_peaked(rankings, n, report.axis) and report.search == "exact"
    assert yes > 15 and no > (15 if n > 3 else 3)


@pytest.mark.parametrize("n", [2, 3, 4, 5, 6, 7, 9, 12])
def test_median_voter_is_the_condorcet_winner_for_an_odd_number_of_single_peaked_voters(n):
    """The theorem, checked against a pairwise count written independently of the package."""
    rng = rng_for(f"analysis-theorem-odd-{n}")
    for _ in range(200):
        voters = 2 * rng.randint(0, 20) + 1
        axis, rankings = random_single_peaked_profile(rng, n, voters)
        report = single_peaked_report(n, rankings)
        champion = naive_condorcet_winner(naive_pairwise(rankings, n))
        assert report.single_peaked is True and report.complete_ballots == voters
        assert champion is not None and report.median_peak == champion == report.condorcet_winner
        assert report.median_peaks == (champion,) and report.matches_theorem is True
        # The median voter by the textbook definition, on the axis the profile was drawn from.
        peaks = sorted(axis.index(ranking[0]) for ranking in rankings)
        assert axis[peaks[voters // 2]] == champion


def test_truncated_ballots_break_the_theorem_which_is_why_they_are_set_aside():
    # Three voters who each name only their favourite, on the line A - B - C.  Every prefix of every ballot
    # is a stretch of the line, so the ballots "fit" it, and the middle voter's favourite is B.  But B does
    # not win head to head: B v A is 1 - 1.  The theorem needs complete rankings.
    bullets = [(A,), (B,), (C,)]
    assert naive_condorcet_winner(naive_pairwise(bullets, 3)) is None
    report = single_peaked_report(3, bullets)
    assert (report.ballots, report.complete_ballots, report.matches_theorem) == (3, 0, None)
    assert report.median_peak is None and report.prediction == "none"
    # A mixed profile: the verdict and the median are those of the complete ballots alone.
    mixed = [(A, B, C), (B, A, C), (B, C, A), (C,), (C,), (C,)]
    report = single_peaked_report(3, mixed)
    assert (report.ballots, report.complete_ballots, report.single_peaked) == (6, 3, True)
    assert report.median_peak == B == report.condorcet_winner  # of the three complete ballots
    assert condorcet_winner(pairwise_matrix(mixed, 3)) is None  # of all six: B v C is 2 - 4, A v B 1 - 2
    again = single_peaked_report(3, mixed[:3] + [(), (A,), (B, A)])  # other incomplete ballots: same verdict
    assert again == report


def test_single_peaked_report_is_bounded_at_the_candidate_limit():
    """64 candidates: the verdict is polynomial, and the fallback search is the bounded greedy one."""
    rng = rng_for("analysis-limit")
    axis, rankings = random_single_peaked_profile(rng, 64, 301)
    report = single_peaked_report(64, rankings)
    assert report.single_peaked is True and report.matches_theorem is True
    assert report.median_peak == condorcet_winner(pairwise_matrix(rankings, 64))
    assert report.axis in (axis, tuple(reversed(axis)))  # 301 random voters pin the line down
    spoiled = rankings + [tuple(rng.sample(range(64), 64)) for _ in range(200)]
    report = single_peaked_report(64, spoiled)
    assert (report.single_peaked, report.search, report.axes_tried) == (False, "greedy", 1)
    assert report.fitting_ballots == sum(1 for r in spoiled if is_single_peaked([r], 64, report.axis)) >= 150


# -- transfers ----------------------------------------------------------------

EXHAUSTING = [(A,)] * 2 + [(B, C)] * 3 + [(C,)] * 4
# Round 1: A 3, B 2, C 1.  C goes, the ballot moves to B.  Round 2: A 3, B 3, a tie; B had fewer in round 1.
EARLIER_TIE = [(A,)] * 3 + [(B,)] * 2 + [(C, B)]


def naive_irv_moves(rankings, n, eliminated_in_order):
    """Follow each ballot by hand through the given eliminations: (to, exhausted) per elimination."""
    standing = set(range(n))
    out = []
    for gone in eliminated_in_order:
        to = [0 if c in standing and c != gone else None for c in range(n)]
        lost = 0
        for ballot in rankings:
            left = [c for c in ballot if c in standing]
            if not left or left[0] != gone:
                continue
            if len(left) == 1:
                lost += 1
            else:
                to[left[1]] += 1
        standing.discard(gone)
        out.append((tuple(to), lost))
    return out


def test_transfers_of_hand_checked_profiles():
    squeeze = tally("irv", 3, rankings=CENTRE_SQUEEZE, tie_seed=SEED)
    assert irv_transfers(squeeze) == (Transfer(1, 1, 214, (0, None, 214), 0),)
    three_way = irv_transfers(tally("borda", 4, rankings=THREE_WAY, tie_seed=SEED))
    assert three_way == (Transfer(1, C, 0, (0, 0, None, 0), 0), Transfer(2, A, 1, (None, 0, None, 1), 0))
    # Truncated ballots: A's two voters named nobody else, so both ballots are exhausted.
    exhausting = tally("irv", 3, rankings=EXHAUSTING, tie_seed=SEED)
    assert irv_transfers(exhausting) == (Transfer(1, A, 2, (None, 0, 0), 2),)
    assert [r["exhausted"] for r in irv_rounds(exhausting)] == [0, 2] and exhausting.winner == C
    assert irv_transfers(exhausting)[0].to_obj() == {
        "eliminated": A, "exhausted": 2, "round": 1, "to": [None, 0, 0], "votes": 2,
    }
    assert irv_transfers(tally("schulze", 3, pairwise=pairwise_matrix(CYCLE, 3), tie_seed=SEED)) is None
    assert irv_transfers(tally("irv", 3, rankings=[(), ()], tie_seed=SEED)) == ()


@pytest.mark.parametrize("n", [2, 3, 4, 6])
def test_transfers_follow_every_ballot_on_random_profiles(n):
    rng = rng_for(f"analysis-transfers-{n}")
    exhausted_seen = 0
    for trial in range(120):
        rankings = random_profile(rng, n, rng.randint(0, 14))
        result = tally("condorcet_irv", n, rankings=rankings, tie_seed=SEEDS[trial % len(SEEDS)])
        rounds, moves = irv_rounds(result), irv_transfers(result)
        assert len(moves) == len(rounds) - 1
        assert [m.eliminated for m in moves] == [r["eliminated"] for r in rounds[:-1]]
        by_hand = naive_irv_moves(rankings, n, [m.eliminated for m in moves])
        assert [(m.to, m.exhausted) for m in moves] == by_hand
        for m in moves:
            assert sum(gain for gain in m.to if gain is not None) + m.exhausted == m.votes
            exhausted_seen += m.exhausted > 0
        # Every ballot is somewhere in every round.
        assert {r["continuing"] + r["exhausted"] for r in rounds} == {len(rankings)}
    assert exhausted_seen > (5 if n > 2 else 0)  # two candidates: an elimination needs an exact tie


# -- ties and the seed ----------------------------------------------------------


# Round 1: A 3, B 3, C 4, D 2.  D goes, one ballot each to A and B.  Round 2: A 4, B 4, C 4, a three-way tie;
# round 1 clears C (4 against 3 and 3) and leaves A and B to the seed.
NARROWED_TIE = [(A,)] * 3 + [(B,)] * 3 + [(C,)] * 4 + [(D, A)] + [(D, B)]


def test_a_three_way_tie_narrowed_by_earlier_rounds_and_then_settled_by_the_seed():
    for seed in SEEDS:
        order = reference_tie_order(4, seed)
        out, stays = sorted((A, B), key=order.index, reverse=True)
        result = tally("irv", 4, rankings=NARROWED_TIE, tie_seed=seed)
        ties = irv_ties(result)
        assert ties[0] == RoundTie(2, 4, (A, B, C), (A, B), "seed", out)
        # The survivor of the pair then ties C at 4 and goes out on the round 1 figures: C wins either way.
        assert ties[1] == RoundTie(3, 4, tuple(sorted((stays, C))), (stays,), "earlier_rounds", stays)
        assert result.winner == C and result.details["winner_tie_broken"] is True  # errs on the side of True
        assert tie_report(4, rankings=NARROWED_TIE, tie_seed=seed).irv_ties == ties
        assert irv_transfers(result)[0] == Transfer(1, D, 2, (1, 1, 0, None), 0)
        assert irv_transfers(result)[1].exhausted == 4  # nobody else is named on those four ballots


def test_ties_hand_checked():
    earlier = tally("irv", 3, rankings=EARLIER_TIE, tie_seed=SEED)
    assert irv_ties(earlier) == (RoundTie(2, 3, (A, B), (B,), "earlier_rounds", B),)
    assert earlier.winner == A and earlier.details["winner_tie_broken"] is False
    assert [m.to_obj()["to"] for m in irv_transfers(earlier)] == [[0, 1, None], [0, None, None]]
    assert irv_transfers(earlier)[1].exhausted == 3
    for seed in SEEDS:
        report = tie_report(3, rankings=SEED_TIE, tie_seed=seed)
        order = reference_tie_order(3, seed)
        assert isinstance(report, TieReport) and report.order == order == tie_order(3, seed)
        assert report.pairwise_ties == ((B, C),)
        out = max((B, C), key=order.index)  # the one the seed puts last goes
        assert report.irv_ties == (RoundTie(1, 3, (B, C), (B, C), "seed", out),)
        assert report.any_tie_broken is True
        for entry in report.rules:
            result = tally(entry.rule, 3, rankings=SEED_TIE, tie_seed=seed)
            assert (entry.tie_broken, entry.winner_tie_broken) == (
                result.tie_broken,
                result.details["winner_tie_broken"],
            )
        assert [entry.rule for entry in report.rules] == list(RULES)
    quiet = tie_report(3, rankings=CENTRE_SQUEEZE, tie_seed=SEED)
    assert (quiet.pairwise_ties, quiet.irv_ties, quiet.any_tie_broken) == ((), (), False)
    assert quiet.irv_ranking_tie_break == "none"
    from_matrix = tie_report(3, pairwise=pairwise_matrix(SEED_TIE, 3), tie_seed=SEED)
    assert [entry.rule for entry in from_matrix.rules] == [r for r in RULES if r not in ("condorcet_irv", "irv")]
    assert (from_matrix.irv_ties, from_matrix.irv_ranking_tie_break) == ((), None)
    assert from_matrix.pairwise_ties == ((B, C),)
    import json

    obj = tie_report(3, rankings=SEED_TIE, tie_seed=SEED).to_obj()
    assert json.loads(json.dumps(obj)) == obj


@pytest.mark.parametrize("n", [3, 4, 5])
def test_ties_on_random_profiles_follow_the_rule_and_the_seed(n):
    rng = rng_for(f"analysis-ties-{n}")
    kinds = {"seed": 0, "earlier_rounds": 0, "narrowed": 0}
    for trial in range(250):
        rankings = random_profile(rng, n, rng.randint(0, 12))
        seed = SEEDS[trial % len(SEEDS)]
        report = tie_report(n, rankings=rankings, tie_seed=seed)  # raises if an elimination ignores the seed
        order = reference_tie_order(n, seed)
        result = tally("irv", n, rankings=rankings, tie_seed=seed)
        rounds = irv_rounds(result)
        assert report.irv_ties == irv_ties(result)
        assert {t.round for t in report.irv_ties} == {r["round"] for r in rounds if r["tie_break"] != "none"}
        for tie in report.irv_ties:
            counts = rounds[tie.round - 1]["counts"]
            assert tie.tied == tuple(c for c in range(n) if counts[c] == min(v for v in counts if v is not None))
            assert set(tie.still_tied) <= set(tie.tied) and tie.eliminated in tie.still_tied
            assert rounds[tie.round - 1]["eliminated"] == tie.eliminated and tie.votes == counts[tie.eliminated]
            if tie.tie_break == "seed":
                assert len(tie.still_tied) > 1 and tie.eliminated == max(tie.still_tied, key=order.index)
                kinds["narrowed"] += len(tie.still_tied) < len(tie.tied)
            else:
                assert tie.still_tied == (tie.eliminated,)
            kinds[tie.tie_break] += 1
        m = pairwise_matrix(rankings, n)
        assert report.pairwise_ties == tuple((i, j) for i in range(n) for j in range(i + 1, n) if m[i][j] == m[j][i])
        assert result.tie_broken is next(e.tie_broken for e in report.rules if e.rule == "irv")
    assert kinds["seed"] > 20 and kinds["earlier_rounds"] > 2


def test_a_tie_report_cannot_be_built_from_nonsense():
    good = tie_report(3, rankings=SEED_TIE, tie_seed=SEED)
    assert replace(good) == good
    for change in (
        {"n_candidates": 1},
        {"order": (0, 1)},
        {"order": (0, 1, 1)},
        {"order": (0, 1, True)},
        {"order": [0, 1, 2]},
        {"order": ("a", "b", "c")},
        {"pairwise_ties": ((2, 1),)},
        {"pairwise_ties": ((1, 1),)},
        {"pairwise_ties": ((1, 3),)},
        {"pairwise_ties": [(1, 2)]},
        {"pairwise_ties": ([1, 2],)},
        {"rules": good.rules + good.rules[:1]},
        {"rules": (replace(good.rules[0], rule="plurality"),)},
        {"rules": (replace(good.rules[0], tie_broken=1),)},
        {"rules": ({"rule": "irv", "tie_broken": True, "winner_tie_broken": True},)},
        {"rules": list(good.rules)},
        {"irv_ties": ({"round": 1},)},
        {"irv_ties": list(good.irv_ties)},
        {"irv_ranking_tie_break": "coin"},
    ):
        with pytest.raises(TallyError):
            replace(good, **change)


def test_tie_report_refuses_what_tally_refuses():
    with pytest.raises(TallyError):
        tie_report(3, rankings=CYCLE, tie_seed=b"")
    assert tie_report(3, rankings=CYCLE, tie_seed=b"", allow_unseeded=True).order == (0, 1, 2)
    for kwargs in (
        {},
        {"rankings": CYCLE, "pairwise": pairwise_matrix(CYCLE, 3)},
        {"rankings": [(0, 0)]},
        {"pairwise": [[0, 1], [1, 0]]},
        {"rankings": "012"},
    ):
        with pytest.raises(TallyError):
            tie_report(3, tie_seed=SEED, **kwargs)
    with pytest.raises(TallyError):
        tie_report(1, rankings=[], tie_seed=SEED)
    with pytest.raises(TallyError):
        tie_report(3, rankings=CYCLE, tie_seed="seed")


# -- head-to-head winner against instant-runoff winner ---------------------------


def test_winner_agreement_hand_checked():
    squeeze = winner_agreement(tally("condorcet_irv", 3, rankings=CENTRE_SQUEEZE, tie_seed=SEED))
    # Don (1) beats Key 556 - 298 and Elle 512 - 342, has the fewest first choices (214) and goes out first.
    assert squeeze == WinnerAgreement("different", 1, 2, 1, 214, 3, "none", 556, 298)
    assert squeeze.to_obj() == {
        "against": 298, "condorcet_winner": 1, "irv_winner": 2, "preferred": 556, "squeezed_round": 1,
        "squeezed_standing": 3, "squeezed_tie_break": "none", "squeezed_votes": 214, "status": "different",
    }
    for rule in RULES:  # the comparison does not depend on the rule the election used
        assert winner_agreement(tally(rule, 3, rankings=CENTRE_SQUEEZE, tie_seed=SEED)) == squeeze
    # A is the Condorcet winner and is eliminated second, with one vote, while A, B and D are standing.
    three_way = winner_agreement(tally("irv", 4, rankings=THREE_WAY, tie_seed=SEED))
    assert three_way == WinnerAgreement("different", A, D, 2, 1, 3, "none", 4, 3)
    nothing = (None,) * 6
    same = winner_agreement(tally("irv", 3, rankings=[(0, 1, 2)] * 5 + [(1, 0, 2)] * 2, tie_seed=SEED))
    assert same == WinnerAgreement("same", 0, 0, *nothing)
    cycle = winner_agreement(tally("irv", 3, rankings=CYCLE, tie_seed=SEED))
    assert cycle == WinnerAgreement("no_condorcet_winner", None, A, *nothing)
    blank = winner_agreement(tally("irv", 3, rankings=[(), ()], tie_seed=SEED))
    assert blank == WinnerAgreement("no_preferences", None, None, *nothing)
    assert winner_agreement(tally("irv", 3, rankings=[], tie_seed=SEED)) == blank
    matrix = winner_agreement(tally("schulze", 3, pairwise=pairwise_matrix(CENTRE_SQUEEZE, 3), tie_seed=SEED))
    assert matrix == WinnerAgreement("no_runoff_count", 1, None, *nothing)
    assert set(AGREEMENTS) == {"same", "different", "no_condorcet_winner", "no_preferences", "no_runoff_count"}


@pytest.mark.parametrize("n", [2, 3, 4, 5, 6])
def test_winner_agreement_on_random_profiles(n):
    """Against a pairwise count written independently, and the instant-runoff rounds of the tally itself."""
    rng = rng_for(f"analysis-agreement-{n}")
    seen = dict.fromkeys(AGREEMENTS, 0)
    for trial in range(300):
        if trial % 3 == 0:  # single-peaked electorates with spread-out peaks squeeze the centre often
            _, rankings = random_single_peaked_profile(rng, n, rng.randint(1, 25))
        else:
            rankings = random_profile(rng, n, rng.randint(0, 14))
        seed = SEEDS[trial % len(SEEDS)]
        result = tally(RULES[trial % len(RULES)], n, rankings=rankings, tie_seed=seed)
        found = winner_agreement(result)
        m = naive_pairwise(rankings, n)
        champion = naive_condorcet_winner(m)
        runoff = result.irv_winner
        seen[found.status] += 1
        assert (found.condorcet_winner, found.irv_winner) == (champion, runoff)
        if not any(rankings):
            assert found.status == "no_preferences" and champion is None and runoff is None
        elif champion is None:
            assert found.status == "no_condorcet_winner" and runoff is not None
        elif champion == runoff:
            assert found.status == "same" and result.winners_agree is True
        else:
            assert found.status == "different" and result.winners_agree is False
            rounds = irv_rounds(result)
            out = [r for r in rounds if r["eliminated"] == champion]
            assert len(out) == 1  # the instant runoff always eliminates the candidate it passes over
            assert found.squeezed_round == out[0]["round"] and found.squeezed_votes == out[0]["counts"][champion]
            assert found.squeezed_standing == sum(v is not None for v in out[0]["counts"]) >= 3
            assert found.squeezed_tie_break == out[0]["tie_break"]
            assert (found.preferred, found.against) == (m[champion][runoff], m[runoff][champion])
            assert found.preferred > found.against
        if found.status != "different":
            assert found.to_obj()["squeezed_round"] is None and found.preferred is None
        # The default rule elects the head-to-head winner whenever there is one, plain instant runoff its own.
        comparison = compare_rules(n, rankings=rankings, tie_seed=seed)
        assert comparison.winner_under("irv").winner == runoff
        assert comparison.winner_under("condorcet_irv").winner == (runoff if champion is None else champion)
        from_matrix = winner_agreement(tally("minimax", n, pairwise=m, tie_seed=seed))
        assert (from_matrix.status, from_matrix.condorcet_winner) == ("no_runoff_count", champion)
    assert seen["no_runoff_count"] == 0 and seen["same"] > 30 and seen["no_preferences"] > 0
    assert (seen["different"] > 3 and seen["no_condorcet_winner"] > 10) or n == 2


def test_winner_agreement_refuses_results_that_no_count_can_produce():
    squeeze = tally("condorcet_irv", 3, rankings=CENTRE_SQUEEZE, tie_seed=SEED)
    landslide = tally("irv", 3, rankings=[(0, 1, 2)] * 500 + [(2, 1, 0)] * 354, tie_seed=SEED)
    blank = tally("irv", 3, rankings=[()] * 854, tie_seed=SEED)
    # Round 1: 2, 3, 4 and candidate 0 goes.  Round 2: 1 and 2 tie 4 - 4 and candidate 1 goes on the round 1
    # figures.  A head-to-head winner cannot lose the last two: its votes there are its head-to-head votes.
    last_two = tally("irv", 3, rankings=[(1,)] * 3 + [(2,)] * 4 + [(0, 1)] + [(0,)], tie_seed=SEED)
    assert [r["eliminated"] for r in irv_rounds(last_two)] == [0, 1, None] and last_two.irv_winner == 2
    forged = [
        replace(squeeze, details={**squeeze.details, "irv": last_two.details["irv"]}),
        # Elle wins the runoff outright in round 1, yet the matrix says Don beats her: not the same ballots.
        replace(squeeze, irv_winner=0, details={**squeeze.details, "irv": landslide.details["irv"]}),
        replace(squeeze, irv_winner=None, winners_agree=None, details={**squeeze.details, "irv": blank.details["irv"]}),
        replace(blank, irv_winner=2, details={**blank.details, "irv": squeeze.details["irv"]}),
        replace(squeeze, winners_agree=True),
        replace(squeeze, winners_agree=None),
        replace(squeeze, irv_winner=1),
        replace(squeeze, irv_winner=True),
        replace(squeeze, condorcet_winner=2),
        replace(squeeze, condorcet_winner=None),
        replace(squeeze, details={"winner_tie_broken": False}),  # an instant-runoff winner without a count
    ]
    for result in forged:
        with pytest.raises(TallyError):
            winner_agreement(result)
    with pytest.raises(TallyError):
        winner_agreement(squeeze.to_obj())


def test_rounds_that_break_the_counting_rule_are_refused():
    result = tally("irv", 3, rankings=EARLIER_TIE, tie_seed=SEED)
    assert [r["counts"] for r in irv_rounds(result)] == [[3, 2, 1], [3, 3, None], [3, None, None]]

    def with_rounds(change):
        record = result.to_obj()["details"]["irv"]
        change(record["rounds"])
        return replace(result, details={**result.details, "irv": record})

    def lose_a_ballot(rounds):
        rounds[1]["exhausted"] = 1

    def wrong_threshold(rounds):
        rounds[0]["threshold"] = 3

    def stop_late(rounds):  # a majority in round 1, yet the count goes on
        rounds[0]["counts"], rounds[0]["eliminated"] = [4, 1, 1], 1
        rounds[1]["counts"], rounds[1]["exhausted"] = [4, None, 1], 1
        rounds[1]["continuing"], rounds[1]["threshold"], rounds[1]["eliminated"] = 5, 3, 2
        rounds[2]["counts"], rounds[2]["continuing"], rounds[2]["exhausted"] = [4, None, None], 4, 2

    def stop_early(rounds):  # nobody has a majority in the last round
        del rounds[2]
        rounds[1]["eliminated"] = None

    def not_the_fewest(rounds):
        rounds[0]["eliminated"] = 1
        rounds[1]["counts"], rounds[1]["continuing"], rounds[1]["exhausted"] = [3, None, 1], 4, 2
        rounds[1]["threshold"], rounds[1]["eliminated"] = 3, None
        del rounds[2]

    def votes_vanish(rounds):  # A loses a vote between rounds, the total still adds up
        rounds[1]["counts"], rounds[1]["continuing"], rounds[1]["exhausted"] = [2, 3, None], 5, 1
        rounds[1]["threshold"], rounds[1]["eliminated"], rounds[1]["tie_break"] = 3, None, "none"
        del rounds[2]

    for change in (lose_a_ballot, wrong_threshold, stop_late, stop_early, not_the_fewest, votes_vanish):
        with pytest.raises(TallyError):
            irv_rounds(with_rounds(change))

    def call_it_seed(rounds):
        rounds[1]["tie_break"] = "seed"

    def call_it_nothing(rounds):
        rounds[1]["tie_break"] = "none"

    def invent_a_tie(rounds):
        rounds[0]["tie_break"] = "seed"

    def tie_in_the_last_round(rounds):
        rounds[2]["tie_break"] = "seed"

    def wrong_one_out(rounds):  # A and B tie in round 2 and the earlier round says B, not A
        rounds[1]["eliminated"] = 0
        rounds[2]["counts"] = [None, 3, None]

    for change in (call_it_seed, call_it_nothing, invent_a_tie, tie_in_the_last_round, wrong_one_out):
        assert irv_rounds(with_rounds(change)) is not None  # each round is fine taken alone
        with pytest.raises(TallyError):
            irv_ties(with_rounds(change))
