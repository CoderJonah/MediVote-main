"""Worked examples published elsewhere, re-counted by ``medivote.tally``.

Every profile below was taken from the named source together with the result
(and the intermediate numbers) the source states, and every stated number is
asserted against what the package computes.  Sources are named by the title
of the page and its section.  They were read for this review in December
2026; the three abbreviations are

* *Lippman*: David Lippman, "Math in Society", chapter "Voting Theory";
* *SEP*: Stanford Encyclopedia of Philosophy, "Voting Methods";
* *Schulze paper*: Markus Schulze, "The Schulze Method of Voting"
  (arXiv 1804.02973), section "Examples".

Where a source uses a convention this package does not (equal ranks at the
top of a ballot, "no opinion" about unlisted candidates, a different Borda
scale), the test says so and shows how the published numbers relate to the
package's.
"""

from fractions import Fraction

import pytest

from medivote.tally import (
    borda,
    borda_scores,
    condorcet_winner,
    copeland,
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
    validate_pairwise,
)

from .test_tally_review import (
    ref_borda_scores,
    ref_condorcet_loser,
    ref_copeland_record,
    ref_copeland_scores,
    ref_minimax_scores,
    ref_weak_pairwise,
)
from .test_tally_support import (
    CHATTANOOGA,
    KNOXVILLE,
    MEMPHIS,
    NASHVILLE,
    SCHULZE_45,
    SCHULZE_45_PAIRWISE,
    SCHULZE_45_STRENGTHS,
    TENNESSEE,
    TENNESSEE_PAIRWISE,
)

SEED = b"published"
OTHER_SEEDS = (b"\x00", b"another seed", b"\xff" * 32)
A, B, C, D, E, F, G = range(7)


def ballots(*groups, names="ABCDEFG"):
    """``ballots((3, "ACB"), (2, "B"))``: three ballots A > C > B and two ballots naming only B."""
    out = []
    for count, text in groups:
        out += [tuple(names.index(ch) for ch in text)] * count
    return out


def head_to_head(profile, n):
    """``{(i, j): (votes for i, votes for j)}`` for i < j."""
    m = pairwise_matrix(profile, n)
    return {(i, j): (m[i][j], m[j][i]) for i in range(n) for j in range(i + 1, n)}


def round_counts(result):
    return [r.counts for r in result.rounds]


def no_tie(result):
    """The result did not involve the tie-break order at all, so it is the same for every seed."""
    return result.tie_broken is False


def from_results(n, results):
    """A pairwise matrix for a table of head-to-head results: a win is 4 votes to 2, a tie 3 to 3.

    ``results`` maps a candidate to the string of candidates they beat; pairs
    not mentioned either way are ties.
    """
    m = [[0 if i == j else 3 for j in range(n)] for i in range(n)]
    for winner, losers in results.items():
        for loser in losers:
            m[winner][loser], m[loser][winner] = 4, 2
    return m


def relation(p):
    """Schulze's relation O as a set of two-letter strings: "ab" when p[a][b] > p[b][a]."""
    n = len(p)
    return {"abcdefg"[i] + "abcdefg"[j] for i in range(n) for j in range(n) if i != j and p[i][j] > p[j][i]}


# =============================================================================
# Instant runoff
# =============================================================================


def test_irv_tennessee():
    # Electowiki, "Tennessee example" (the instant-runoff count); the profile
    # is the one Wikipedia uses throughout its articles on single-winner methods.
    #   Round 1: Memphis 42, Nashville 26, Knoxville 17, Chattanooga 15: Chattanooga eliminated.
    #   Round 2: Memphis 42, Nashville 26, Knoxville 32: Nashville eliminated.
    #   Round 3: Knoxville 58, Memphis 42.
    result = irv(TENNESSEE, 4, SEED)
    assert round_counts(result) == [(42, 26, 15, 17), (42, 26, None, 32), (42, None, None, 58)]
    assert [r.eliminated for r in result.rounds] == [CHATTANOOGA, NASHVILLE, None]
    assert result.winner == KNOXVILLE and no_tie(result)


def test_irv_lippman_example_5():
    # Lippman, "Instant Runoff Voting", Example 5 (20 voters, five candidates).
    #   First choices: A 0, B 9, C 4, D 6, E 1.  A, then E, are eliminated;
    #   E's vote goes to D: B 9, C 4, D 7.  C is eliminated; its votes go to
    #   D: B 9, D 11.  D wins.
    profile = ballots((3, "BCADE"), (4, "CADBE"), (4, "BDCAE"), (6, "DCAEB"), (2, "BEACD"), (1, "EADBC"))
    result = irv(profile, 5, SEED)
    assert round_counts(result) == [
        (0, 9, 4, 6, 1),
        (None, 9, 4, 6, 1),
        (None, 9, 4, 7, None),
        (None, 9, None, 11, None),
    ]
    assert [r.eliminated for r in result.rounds] == [A, E, C, None]
    assert result.winner == D and no_tie(result)


def test_irv_lippman_example_7():
    # Lippman, "Instant Runoff Voting", Example 7 (Adams, Brown, Carter; 100 voters).
    #   Adams 37, Brown 34, Carter 29.  Carter is eliminated: Adams 66, Brown 34.
    profile = ballots((37, "ABC"), (22, "BCA"), (12, "BAC"), (29, "CAB"))
    result = irv(profile, 3, SEED)
    assert round_counts(result) == [(37, 34, 29), (66, 34, None)]
    assert result.winner == A and no_tie(result)


LIPPMAN_TRUNCATED = ballots(
    (44, "GMB"), (14, "GBM"), (20, "G"), (70, "MGB"), (22, "MBG"), (80, "BMG"), (39, "B"), names="GMB"
)


def test_irv_lippman_truncated_ballots():
    # Lippman, "Instant Runoff Voting", "Try it Now" exercise with ballots that
    # do not rank everybody (289 voters; candidates G, M, B).
    #   First choices G 78, M 92, B 119.  G is eliminated; 44 of its ballots go
    #   to M, 14 to B and 20 name nobody else: M 136, B 133.  M wins.
    g, m, b = 0, 1, 2
    result = irv(LIPPMAN_TRUNCATED, 3, SEED)
    assert round_counts(result) == [(78, 92, 119), (None, 136, 133)]
    assert [(r.continuing, r.exhausted, r.threshold) for r in result.rounds] == [(289, 0, 145), (269, 20, 135)]
    assert result.winner == m and no_tie(result)
    # The same page's head-to-head numbers: G v M 78-172, G v B 148-141, M v B 136-133.
    assert head_to_head(LIPPMAN_TRUNCATED, 3) == {(g, m): (78, 172), (g, b): (148, 141), (m, b): (136, 133)}


def test_irv_hare_example_from_the_stanford_encyclopedia():
    # SEP, section on the Hare rule: 7 A>B>C>D, 5 B>C>D>A, 4 D>B>C>A, 3 C>D>A>B.  The Hare winner is D.
    profile = ballots((7, "ABCD"), (5, "BCDA"), (4, "DBCA"), (3, "CDAB"))
    result = irv(profile, 4, SEED)
    assert round_counts(result) == [(7, 5, 3, 4), (7, 5, None, 7), (7, None, None, 12)]
    assert result.winner == D and no_tie(result)


def test_irv_is_not_consistent():
    # Wikipedia, "Consistency criterion", section "Instant-runoff voting".
    #   First group: B eliminated, A beats C 6-4.  Second group: C eliminated,
    #   A beats B 7-6.  Together: C eliminated, B beats A 12-11.
    first = ballots((4, "ABC"), (2, "BAC"), (4, "CBA"))
    second = ballots((4, "ABC"), (6, "BAC"), (3, "CAB"))
    assert round_counts(irv(first, 3, SEED)) == [(4, 2, 4), (6, None, 4)]
    assert round_counts(irv(second, 3, SEED)) == [(4, 6, 3), (7, 6, None)]
    assert round_counts(irv(first + second, 3, SEED)) == [(8, 8, 7), (11, 12, None)]
    assert [irv(p, 3, SEED).winner for p in (first, second, first + second)] == [A, A, B]


# Burlington, Vermont, mayoral election of 2009 as a three-candidate profile.
# rangevoting.org, "Burlington Vermont 2009 IRV mayor election" (the count of
# the ballot images by candidate order; 8833 ballots that rank at least one
# of Montroll, Kiss and Wright).  The official count, quoted in Wikipedia,
# "2009 Burlington mayoral election", differs by a handful of votes (final
# round Kiss 4313, Wright 4061) because it also handles the minor candidates,
# write-ins and spoiled rankings.
MONTROLL, KISS, WRIGHT = 0, 1, 2
BURLINGTON = ballots(
    (1332, "MKW"),
    (767, "MWK"),
    (455, "M"),
    (2043, "KMW"),
    (371, "KWM"),
    (568, "K"),
    (1513, "WMK"),
    (495, "WKM"),
    (1289, "W"),
    names="MKW",
)


def test_irv_burlington_2009():
    assert len(BURLINGTON) == 8833
    result = irv(BURLINGTON, 3, SEED)
    #   First choices: Montroll 2554, Kiss 2982, Wright 3297.  Montroll is
    #   eliminated; Kiss beats Wright 4314 to 4064 with 455 ballots exhausted.
    assert round_counts(result) == [(2554, 2982, 3297), (None, 4314, 4064)]
    assert result.rounds[-1].exhausted == 455 and result.winner == KISS and no_tie(result)
    #   Head to head: Montroll beats Kiss 4067-3477 and Wright 4597-3668; Kiss beats Wright 4314-4064.
    assert head_to_head(BURLINGTON, 3) == {
        (MONTROLL, KISS): (4067, 3477),
        (MONTROLL, WRIGHT): (4597, 3668),
        (KISS, WRIGHT): (4314, 4064),
    }
    #   So: plurality winner Wright, instant-runoff winner Kiss, Condorcet winner Montroll.
    assert condorcet_winner(pairwise_matrix(BURLINGTON, 3)) == MONTROLL
    # "Majority" in instant runoff means of the ballots still counting: Kiss
    # won with 4314 of the 8378 continuing ballots, which is less than half of
    # the 8833 cast.
    last = result.rounds[-1]
    assert 2 * 4314 > last.continuing == 8378 and 2 * 4314 < 8833


# Alaska, special election for US House, August 2022.  Graham-Squire and
# McCune, "A Mathematical Analysis of the 2022 Alaska Special Election for US
# House" (arXiv 2209.04764), Table 1: the ballots reduced to the three
# candidates Begich, Palin, Peltola.
BEGICH, PALIN, PELTOLA = 0, 1, 2
ALASKA = ballots(
    (27053, "BSP"),
    (15467, "BPS"),
    (11290, "B"),
    (34049, "SBP"),
    (3652, "SPB"),
    (21272, "S"),
    (47407, "PBS"),
    (4645, "PSB"),
    (23747, "P"),
    names="BSP",  # B = Begich, S = Sarah Palin, P = Peltola
)


def test_irv_alaska_2022_special_election():
    result = irv(ALASKA, 3, SEED)
    #   Round 1: Begich 53810, Palin 58973, Peltola 75799.  Begich is
    #   eliminated; Peltola beats Palin 91266 to 86026 (11290 ballots exhausted).
    assert round_counts(result) == [(53810, 58973, 75799), (None, 86026, 91266)]
    assert result.rounds[-1].exhausted == 11290 and result.winner == PELTOLA and no_tie(result)
    #   Begich beats Peltola 87859-79451 and Palin 101217-63618 head to head:
    #   he is the Condorcet winner, and Palin, who loses to both, the Condorcet loser.
    pairs = head_to_head(ALASKA, 3)
    assert pairs[BEGICH, PELTOLA] == (87859, 79451) and pairs[BEGICH, PALIN] == (101217, 63618)
    m = pairwise_matrix(ALASKA, 3)
    assert condorcet_winner(m) == BEGICH and ref_condorcet_loser(m) == PALIN
    # The same paper's monotonicity paradox: had 6000 of the Palin-only voters
    # instead ranked Peltola first and Palin second, Palin would have been
    # eliminated first and Begich would have beaten Peltola 87859 to 85451.
    changed = ballots(
        (27053, "BSP"), (15467, "BPS"), (11290, "B"), (34049, "SBP"), (3652, "SPB"), (15272, "S"),
        (47407, "PBS"), (4645 + 6000, "PSB"), (23747, "P"), names="BSP",
    )
    result = irv(changed, 3, SEED)
    assert round_counts(result) == [(53810, 52973, 81799), (87859, None, 85451)]
    assert result.winner == BEGICH


def test_where_instant_runoff_and_the_condorcet_winner_part_company():
    # The three profiles above in which the candidate who beats every other
    # head to head is eliminated by instant runoff: what tally() reports.
    for profile, n, irv_winner, champion in (
        (TENNESSEE, 4, KNOXVILLE, NASHVILLE),
        (BURLINGTON, 3, KISS, MONTROLL),
        (ALASKA, 3, PELTOLA, BEGICH),
    ):
        by_rule = {rule: tally(rule, n, rankings=profile, tie_seed=SEED) for rule in ("irv", "condorcet_irv")}
        assert by_rule["irv"].winner == irv_winner
        assert by_rule["condorcet_irv"].winner == champion
        assert by_rule["condorcet_irv"].details["method"] == "condorcet"
        for result in by_rule.values():
            assert (result.condorcet_winner, result.irv_winner, result.winners_agree) == (champion, irv_winner, False)


# =============================================================================
# Condorcet winner, Condorcet loser, Smith set
# =============================================================================

# Lippman, "What's Wrong with Plurality?" / "Instant Runoff Voting", the
# city-council example (Don, Key, Elle; 854 voters): 342 Elle>Don>Key,
# 214 Don>Key>Elle, 298 Key>Don>Elle.
DON, KEY, ELLE = 0, 1, 2
CITY_COUNCIL = ballots((342, "EDK"), (214, "DKE"), (298, "KDE"), names="DKE")


def test_condorcet_winner_lippman_city_council():
    #   Don beats Elle 512-342 and Key 556-298: Don is the Condorcet winner.
    #   Under instant runoff Don, with the fewest first choices (214), is
    #   eliminated first and Key beats Elle 512 to 342.
    assert head_to_head(CITY_COUNCIL, 3) == {(DON, KEY): (556, 298), (DON, ELLE): (512, 342), (KEY, ELLE): (512, 342)}
    assert condorcet_winner(pairwise_matrix(CITY_COUNCIL, 3)) == DON
    result = irv(CITY_COUNCIL, 3, SEED)
    assert round_counts(result) == [(214, 298, 342), (None, 512, 342)]
    assert result.winner == KEY and no_tie(result)
    # The textbook centre squeeze, and an instance of the median voter
    # theorem: on the axis Elle - Don - Key every ballot is single-peaked and
    # the median voter's first choice is Don.
    axis = (ELLE, DON, KEY)
    assert is_single_peaked(CITY_COUNCIL, 3, axis) and median_peak(CITY_COUNCIL, axis) == DON
    for rule in ("condorcet_irv", "ranked_pairs", "schulze", "minimax", "copeland", "borda"):
        assert tally(rule, 3, rankings=CITY_COUNCIL, tie_seed=SEED).winner == DON


def test_condorcet_winner_and_loser_from_the_stanford_encyclopedia():
    # SEP, section "Examples of voting methods" / "Condorcet's other paradox".
    # 21 voters: 3 A>B>C>D, 5 A>C>B>D, 7 B>D>C>A, 6 C>B>D>A.
    #   A is the plurality winner and the Condorcet loser, C the Condorcet
    #   winner, and the Borda scores are A 24, B 44, C 38, D 20, so Borda elects B.
    profile = ballots((3, "ABCD"), (5, "ACBD"), (7, "BDCA"), (6, "CBDA"))
    m = pairwise_matrix(profile, 4)
    assert condorcet_winner(m) == C and ref_condorcet_loser(m) == A and smith_set(m) == (C,)
    assert borda_scores(profile, 4) == [24, 44, 38, 20]
    assert tally("borda", 4, rankings=profile, tie_seed=SEED).winner == B
    # Condorcet's own 81 voters: 30 A>B>C, 1 A>C>B, 29 B>A>C, 10 B>C>A, 10 C>A>B, 1 C>B>A.
    #   A is the Condorcet winner (41-40 over B, 60-21 over C); Borda: A 101, B 109, C 33.
    profile = ballots((30, "ABC"), (1, "ACB"), (29, "BAC"), (10, "BCA"), (10, "CAB"), (1, "CBA"))
    assert head_to_head(profile, 3) == {(A, B): (41, 40), (A, C): (60, 21), (B, C): (69, 12)}
    assert condorcet_winner(pairwise_matrix(profile, 3)) == A
    assert borda_scores(profile, 3) == [101, 109, 33]
    assert tally("borda", 3, rankings=profile, tie_seed=SEED).winner == B
    assert tally("condorcet_irv", 3, rankings=profile, tie_seed=SEED).winner == A


def test_smith_set_wikipedia_first_example():
    # Wikipedia, "Smith set", first example: 40 D>A>B>C, 35 B>C>A>D, 25 C>A>B>D.
    #   Pairwise matrix as printed; A beats B, B beats C, C beats A and all
    #   three beat D 60-40, so the Smith set is {A, B, C}.
    profile = ballots((40, "DABC"), (35, "BCAD"), (25, "CABD"))
    m = pairwise_matrix(profile, 4)
    assert m == [[0, 65, 40, 60], [35, 0, 75, 60], [60, 25, 0, 60], [40, 40, 40, 0]]
    assert smith_set(m) == (A, B, C) and condorcet_winner(m) is None
    # Wikipedia, "Smith criterion", uses the same shape of profile to show that
    # minimax does not satisfy it.  Here D, outside the Smith set, has a worst
    # defeat of 60, the same as A's: minimax is tied between them, and which
    # one it elects is up to the tie-break.
    outcome = minimax(m, SEED)
    assert outcome.details["scores"] == [60, 65, 75, 60] and outcome.details["leaders"] == [A, D]
    assert outcome.details["winner_tie_broken"] is True
    assert {minimax(m, bytes([k])).winner for k in range(1, 30)} == {A, D}
    # Ranked pairs, Schulze and Copeland cannot elect D, whatever the seed.
    for rule in (ranked_pairs, schulze, copeland):
        assert {rule(m, bytes([k])).winner for k in range(1, 30)} <= {A, B, C}


def test_smith_set_wikipedia_second_example():
    # Wikipedia, "Smith set", second example: a table of head-to-head results
    # for seven candidates (1 = win, 1/2 = tie, 0 = loss) with the Copeland
    # scores A 5, B 1, C 3.5, D 5, E 0, F 2.5, G 4 and the Smith set
    # {A, D, G, C, F}.  Only wins and ties are published, so the matrix here
    # gives every win as 4 votes to 2 and every tie as 3 to 3.
    m = from_results(7, {A: [B, C, D, E, F], B: [E], C: [B, E, G], D: [B, C, E, F, G], F: [B, E], G: [A, B, E, F]})
    validate_pairwise(m, 7, 6)
    assert smith_set(m) == (A, C, D, F, G)
    published = [Fraction(5), Fraction(1), Fraction(7, 2), Fraction(5), Fraction(0), Fraction(5, 2), Fraction(4)]
    assert ref_copeland_scores(m, Fraction(1, 2)) == published
    # This package scores wins minus losses, which is twice the published
    # score minus (n - 1): the same order, in whole numbers.
    assert copeland(m, SEED).details["scores"] == [2 * score - 6 for score in published] == [4, -4, 1, 4, -6, -1, 2]


def test_smith_set_electowiki_examples():
    # Electowiki, "Smith set".
    #   17 A>B>C, 17 B>C>A, 17 C>A>B, 49 D (only D ranked): A, B and C each beat D 51-49; Smith set {A, B, C}.
    profile = ballots((17, "ABC"), (17, "BCA"), (17, "CAB"), (49, "D"))
    m = pairwise_matrix(profile, 4)
    assert [(m[c][D], m[D][c]) for c in (A, B, C)] == [(51, 49)] * 3
    assert smith_set(m) == (A, B, C)
    #   35 A>B>C, 20 B>A>C, 45 C>B>A: B beats both others, Smith set {B}.
    assert smith_set(pairwise_matrix(ballots((35, "ABC"), (20, "BAC"), (45, "CBA")), 3)) == (B,)
    #   One voter for A and one for B: they tie, Smith set {A, B}.
    assert smith_set(pairwise_matrix(ballots((1, "A"), (1, "B")), 2)) == (A, B)
    #   The seven-candidate table of wins, losses and ties: Smith set {A, B, C, D, E}.
    m = from_results(7, {A: [B, D, E, F, G], B: [C, D, E, F, G], C: [A, E, F, G], D: [C, F, G], E: [F, G], F: [G]})
    assert smith_set(m) == (A, B, C, D, E)


# =============================================================================
# Ranked pairs
# =============================================================================


def locked_pairs(outcome):
    return [(p["winner"], p["loser"], p["votes"], p["locked"]) for p in outcome.details["pairs"]]


def test_ranked_pairs_tennessee():
    # Wikipedia, "Ranked pairs", section "An example".  The sorted list of majorities:
    #   Chattanooga over Knoxville 83, Nashville over Knoxville 68, Nashville
    #   over Chattanooga 68, Nashville over Memphis 58, Chattanooga over
    #   Memphis 58, Knoxville over Memphis 58.  All are locked in; the order
    #   is Nashville, Chattanooga, Knoxville, Memphis.
    outcome = ranked_pairs(TENNESSEE_PAIRWISE, SEED)
    assert sorted(locked_pairs(outcome)) == sorted(
        [
            (CHATTANOOGA, KNOXVILLE, 83, True),
            (NASHVILLE, KNOXVILLE, 68, True),
            (NASHVILLE, CHATTANOOGA, 68, True),
            (NASHVILLE, MEMPHIS, 58, True),
            (CHATTANOOGA, MEMPHIS, 58, True),
            (KNOXVILLE, MEMPHIS, 58, True),
        ]
    )
    assert [p["votes"] for p in outcome.details["pairs"]] == [83, 68, 68, 58, 58, 58]
    assert outcome.ranking == (NASHVILLE, CHATTANOOGA, KNOXVILLE, MEMPHIS) and no_tie(outcome)


def test_ranked_pairs_participation_example():
    # Wikipedia, "Participation criterion", section "Ranked pairs".
    #   22 voters: sorted A>D 15, B>C 15, D>B 15, B>A 14, C>A 14, C>D 14.
    #   The first three are locked, the other three would each close a cycle:
    #   A > D > B > C.
    before = ballots((8, "ADBC"), (7, "BCAD"), (7, "CDBA"))
    outcome = ranked_pairs(pairwise_matrix(before, 4), SEED)
    assert sorted(locked_pairs(outcome)) == sorted(
        [(A, D, 15, True), (B, C, 15, True), (D, B, 15, True), (B, A, 14, False), (C, A, 14, False), (C, D, 14, False)]
    )
    assert outcome.ranking == (A, D, B, C) and no_tie(outcome)
    #   Four more voters A>B>C>D: A>D 19, B>C 19, C>D 18 locked; D>B 15
    #   skipped; B>A 14 and C>A 14 locked: B > C > A > D.  The four voters,
    #   who prefer A, made A lose by voting.
    outcome = ranked_pairs(pairwise_matrix(before + ballots((4, "ABCD")), 4), SEED)
    assert sorted(locked_pairs(outcome)) == sorted(
        [(A, D, 19, True), (B, C, 19, True), (C, D, 18, True), (D, B, 15, False), (B, A, 14, True), (C, A, 14, True)]
    )
    assert outcome.ranking == (B, C, A, D) and no_tie(outcome)


def test_ranked_pairs_consistency_example():
    # Wikipedia, "Consistency criterion", section "Ranked pairs".
    #   First group (16): B>C 13, A>B 10, C>A 9 (not locked): A > B > C.
    #   Second group (23): A>C 17, C>B 15, B>A 14 (not locked): A > C > B.
    #   Together: A>C 24, B>C 21, B>A 20: B > A > C.
    first = ballots((7, "ABC"), (6, "BCA"), (3, "CAB"))
    second = ballots((9, "ACB"), (8, "BAC"), (6, "CBA"))
    outcome = ranked_pairs(pairwise_matrix(first, 3), SEED)
    assert locked_pairs(outcome) == [(B, C, 13, True), (A, B, 10, True), (C, A, 9, False)]
    assert outcome.ranking == (A, B, C) and no_tie(outcome)
    outcome = ranked_pairs(pairwise_matrix(second, 3), SEED)
    assert locked_pairs(outcome) == [(A, C, 17, True), (C, B, 15, True), (B, A, 14, False)]
    assert outcome.ranking == (A, C, B) and no_tie(outcome)
    outcome = ranked_pairs(pairwise_matrix(first + second, 3), SEED)
    assert locked_pairs(outcome) == [(A, C, 24, True), (B, C, 21, True), (B, A, 20, True)]
    assert outcome.ranking == (B, A, C) and no_tie(outcome)


def test_ranked_pairs_electowiki_examples():
    # Electowiki, "Ranked Pairs", examples.
    #   48 A>B>C, 3 B>C>A, 49 C>A>B: A>B 97, C>A 52, B>C 51 (skipped): C > A > B.
    outcome = ranked_pairs(pairwise_matrix(ballots((48, "ABC"), (3, "BCA"), (49, "CAB")), 3), SEED)
    assert locked_pairs(outcome) == [(A, B, 97, True), (C, A, 52, True), (B, C, 51, False)]
    assert outcome.ranking == (C, A, B) and no_tie(outcome)
    #   4 A>B>C, 3 B>C>A, 5 C>A>B: A>B 9, C>A 8, B>C 7 (discarded): C > A > B.
    outcome = ranked_pairs(pairwise_matrix(ballots((4, "ABC"), (3, "BCA"), (5, "CAB")), 3), SEED)
    assert locked_pairs(outcome) == [(A, B, 9, True), (C, A, 8, True), (B, C, 7, False)]
    assert outcome.ranking == (C, A, B) and no_tie(outcome)
    # Electowiki, "Maximize Affirmed Majorities", example (Rock, Scissors, Paper):
    #   40 R>S>P, 35 S>P>R, 25 P>R>S: S>P 75, R>S 65, P>R 60 (skipped): Rock wins.
    rock, scissors, paper = 0, 1, 2
    outcome = ranked_pairs(pairwise_matrix(ballots((40, "RSP"), (35, "SPR"), (25, "PRS"), names="RSP"), 3), SEED)
    assert locked_pairs(outcome) == [(scissors, paper, 75, True), (rock, scissors, 65, True), (paper, rock, 60, False)]
    assert outcome.ranking == (rock, scissors, paper) and no_tie(outcome)


# =============================================================================
# Schulze
# =============================================================================


def test_schulze_wikipedia_example():
    # Wikipedia, "Schulze method", section "Example" (45 voters, five
    # candidates; it is Example 3 of the Schulze paper).  The matrices of
    # pairwise preferences d and of strongest-path strengths p are as printed
    # there, and the result is E > A > C > B > D.
    m = pairwise_matrix(SCHULZE_45, 5)
    assert m == SCHULZE_45_PAIRWISE
    assert strongest_paths(m) == SCHULZE_45_STRENGTHS
    assert relation(strongest_paths(m)) == {"ab", "ac", "ad", "bd", "cb", "cd", "ea", "eb", "ec", "ed"}
    outcome = schulze(m, SEED)
    assert outcome.ranking == (E, A, C, B, D) and outcome.details["potential_winners"] == [E] and no_tie(outcome)


SCHULZE_PAPER = {
    # example: (ballots, pairwise matrix N, strongest paths P or None where not copied, relation O, winners S)
    1: (
        ((8, "ACDB"), (2, "BADC"), (4, "CDBA"), (4, "DBAC"), (3, "DCBA")),
        [[0, 8, 14, 10], [13, 0, 6, 2], [7, 15, 0, 12], [11, 19, 9, 0]],
        [[0, 14, 14, 12], [13, 0, 13, 12], [13, 15, 0, 12], [13, 19, 13, 0]],
        {"ab", "ac", "cb", "da", "db", "dc"},
        [D],
    ),
    2: (
        ((3, "ACDB"), (9, "BACD"), (8, "CDAB"), (5, "DABC"), (5, "DBCA")),
        [[0, 16, 17, 12], [14, 0, 19, 9], [13, 11, 0, 20], [18, 21, 10, 0]],
        [[0, 17, 17, 17], [18, 0, 19, 19], [18, 20, 0, 20], [18, 21, 19, 0]],
        {"ba", "ca", "cb", "cd", "da", "db"},
        [C],
    ),
    4: (
        ((3, "ABCD"), (2, "CBDA"), (2, "DABC"), (2, "DBCA")),
        [[0, 5, 5, 3], [4, 0, 7, 5], [4, 2, 0, 5], [6, 4, 4, 0]],
        None,
        {"bc", "da"},
        [B, D],
    ),
    5: (
        ((12, "ABCD"), (6, "ADBC"), (9, "BCDA"), (15, "CDAB"), (21, "DBAC")),
        [[0, 33, 39, 18], [30, 0, 48, 21], [24, 15, 0, 36], [45, 42, 27, 0]],
        [[0, 36, 39, 36], [36, 0, 48, 36], [36, 36, 0, 36], [45, 42, 42, 0]],
        {"ac", "bc", "da", "db", "dc"},
        [D],
    ),
    6: (
        ((8, "ACDB"), (2, "BCDA"), (3, "BDAC"), (5, "CBDA"), (1, "CDBA"), (3, "DABC"), (1, "DBAC")),
        [[0, 11, 15, 8], [12, 0, 9, 10], [8, 14, 0, 16], [15, 13, 7, 0]],
        [[0, 14, 15, 15], [12, 0, 12, 12], [15, 14, 0, 16], [15, 14, 15, 0]],
        {"ab", "cb", "cd", "db"},
        [A, C],
    ),
}


@pytest.mark.parametrize("example", sorted(SCHULZE_PAPER))
def test_schulze_paper_examples(example):
    # Schulze paper, section "Examples": Example 1 (21 voters), Example 2 (30),
    # Example 4 (9), Example 5 (63) and Example 6 (23).  For each: the matrix
    # N of pairwise preferences, the strengths P of the strongest paths, the
    # relation O and the set S of potential winners, all as printed.
    groups, published_n, published_p, published_o, published_s = SCHULZE_PAPER[example]
    profile = ballots(*groups)
    m = pairwise_matrix(profile, 4)
    assert m == published_n
    p = strongest_paths(m)
    if published_p is not None:
        assert p == published_p
    assert relation(p) == published_o
    outcome = schulze(m, SEED)
    assert outcome.details["potential_winners"] == published_s
    assert outcome.winner in published_s
    # One potential winner: no tie-break for the winner.  Two (Examples 4 and
    # 6): the paper leaves the choice to its tie-breaking ballot; this package
    # to the seed, which can give either.
    assert outcome.details["winner_tie_broken"] == (len(published_s) > 1)
    assert {schulze(m, bytes([k])).winner for k in range(1, 30)} == set(published_s)


def test_schulze_later_no_harm_example():
    # Wikipedia, "Later-no-harm criterion", section "Schulze method".  The
    # ballots have equal ranks at the top (A = B > C), which a ranking in
    # this package cannot express, so the published matrices are counted by
    # the reference and then given to the package as matrices.
    names = "ABC"
    honest = [(3, ["A", "B", "C"]), (1, ["AB", "C"]), (2, ["AC", "B"]), (3, ["B", "A", "C"]),
              (1, ["B", "AC"]), (1, ["B", "C", "A"]), (4, ["C", "AB"]), (1, ["C", "B", "A"])]
    #   d = [[-, 5, 7], [6, -, 9], [6, 7, -]]: B beats A 6-5 and C 9-7 and wins.
    m = ref_weak_pairwise(honest, names)
    assert m == [[0, 5, 7], [6, 0, 9], [6, 7, 0]]
    assert condorcet_winner(m) == B and schulze(m, SEED).winner == B
    #   If the three A>B>C voters name only A:
    #   d = [[-, 5, 7], [6, -, 6], [6, 7, -]], p = [[-, 7, 7], [6, -, 6], [6, 7, -]]
    #   and the result is A > C > B: hiding their later preferences helped them.
    truncated = [(3, ["A"])] + honest[1:]
    m = ref_weak_pairwise(truncated, names)
    assert m == [[0, 5, 7], [6, 0, 6], [6, 7, 0]]
    assert strongest_paths(m) == [[0, 7, 7], [6, 0, 6], [6, 7, 0]]
    outcome = schulze(m, SEED)
    assert outcome.ranking == (A, C, B) and no_tie(outcome)


# =============================================================================
# Minimax
# =============================================================================


def test_minimax_tennessee():
    # Wikipedia, "Minimax Condorcet method", section "Example with Condorcet winner".
    #   Worst pairwise defeat (winning votes): Memphis 58, Nashville 0, Chattanooga 68, Knoxville 83.
    #   Worst margin:                           Memphis 16, Nashville -16, Chattanooga 36, Knoxville 66.
    #   Worst opposition:                       Memphis 58, Nashville 42, Chattanooga 68, Knoxville 83.
    #   Nashville wins under all three.
    outcome = minimax(TENNESSEE_PAIRWISE, SEED)
    assert outcome.details["scores"] == [58, 0, 68, 83] == ref_minimax_scores(TENNESSEE_PAIRWISE, "winning_votes")
    assert ref_minimax_scores(TENNESSEE_PAIRWISE, "margins") == [16, -16, 36, 66]
    assert ref_minimax_scores(TENNESSEE_PAIRWISE, "pairwise_opposition") == [58, 42, 68, 83]
    assert outcome.ranking == (NASHVILLE, MEMPHIS, CHATTANOOGA, KNOXVILLE) and no_tie(outcome)


def test_minimax_wikipedia_three_variants_example():
    # Wikipedia, "Minimax Condorcet method", section "Example with Condorcet
    # winner that is not elected winner (for pairwise opposition)".
    #   4 A=C>B, 47 A>C>B, 43 C>B>A, 6 B>A=C (per cent).
    #   A beats B 51-49 and C 47-43 (the Condorcet winner); C beats B 94-6.
    #   Winning votes: A 0, B 94, C 47.  Margins: A -2, B 88, C 4.  Both elect A.
    #   Pairwise opposition: A 49, B 94, C 47: elects C.
    m = ref_weak_pairwise([(4, ["AC", "B"]), (47, ["A", "C", "B"]), (43, ["C", "B", "A"]), (6, ["B", "AC"])], "ABC")
    assert m == [[0, 51, 47], [49, 0, 6], [43, 94, 0]]
    assert ref_minimax_scores(m, "winning_votes") == [0, 94, 47]
    assert ref_minimax_scores(m, "margins") == [-2, 88, 4]
    assert ref_minimax_scores(m, "pairwise_opposition") == [49, 94, 47]
    outcome = minimax(m, SEED)
    assert outcome.details["scores"] == [0, 94, 47] and outcome.winner == A == condorcet_winner(m) and no_tie(outcome)


def test_minimax_wikipedia_example_without_condorcet_winner():
    # Wikipedia, "Minimax Condorcet method", section "Example without Condorcet winner".
    #   30 A>C>B>D, 15 D>B>A>C, 14 D>B>C>A, 6 B>C>A>D, 4 D>C>A=B, 16 C>A=B,
    #   14 B>C, 3 C>A, where the last three groups express NO OPINION about
    #   the candidates they leave out.
    names = "ABCD"
    profile = [(30, ["A", "C", "B", "D"]), (15, ["D", "B", "A", "C"]), (14, ["D", "B", "C", "A"]),
               (6, ["B", "C", "A", "D"]), (4, ["D", "C", "AB"]), (16, ["C", "AB"]), (14, ["B", "C"]),
               (3, ["C", "A"])]
    #   Published pairwise results: B-A 35-30, A-C 45-43, A-D 36-33, C-B 50-49, B-D 36-33, C-D 36-33.
    published = [[0, 30, 45, 36], [35, 0, 49, 36], [43, 50, 0, 36], [33, 33, 33, 0]]
    assert ref_weak_pairwise(profile, names, unranked="no_opinion") == published
    #   Worst defeat by winning votes: A 35, B 50, C 45, D 36: A wins.
    #   By margin: A 5, B 1, C 2, D 3: B wins.  By opposition: A 43, B 50, C 49, D 36: D wins.
    assert ref_minimax_scores(published, "winning_votes") == [35, 50, 45, 36]
    assert ref_minimax_scores(published, "margins") == [5, 1, 2, 3]
    assert ref_minimax_scores(published, "pairwise_opposition") == [43, 50, 49, 36]
    assert ref_copeland_record(published) == [(2, 0, 1), (2, 0, 1), (2, 0, 1), (0, 0, 3)]
    outcome = minimax(published, SEED)
    assert outcome.details["scores"] == [35, 50, 45, 36] and outcome.winner == A and no_tie(outcome)
    # This package reads an unlisted candidate as ranked BELOW every listed
    # one, not as "no opinion".  Counted that way the same ballots give a
    # different matrix: the 14 "B>C" ballots now count for C against A, the 3
    # "C>A" ballots for C against B, and so on.  C then beats A 57-45, B 53-49
    # and D 69-33 and is the Condorcet winner, whom every Condorcet rule
    # elects.  How unlisted candidates are read is part of the rule.
    ours = ref_weak_pairwise(profile, names, unranked="below")
    assert ours == [[0, 33, 45, 55], [49, 0, 49, 66], [57, 53, 0, 69], [33, 33, 33, 0]]
    assert condorcet_winner(ours) == C
    for rule in (ranked_pairs, schulze, minimax, copeland):
        assert rule(ours, SEED).winner == C


def test_minimax_can_elect_the_condorcet_loser():
    # Wikipedia, "Condorcet loser criterion", section "Minimax".
    #   1 A>B>C>L, 1 A>B>L>C, 3 B>C>A>L, 1 C>L>A>B, 1 L>A>B>C, 2 L>C>A>B.
    #   A beats B 6-3, B beats C 6-3, C beats A 6-3; L loses to each of them
    #   4-5.  Worst defeats: A 6, B 6, C 6, L 5 (margins 3, 3, 3, 1): L, the
    #   Condorcet loser, is the minimax winner.
    loser = D
    profile = ballots((1, "ABCL"), (1, "ABLC"), (3, "BCAL"), (1, "CLAB"), (1, "LABC"), (2, "LCAB"), names="ABCL")
    m = pairwise_matrix(profile, 4)
    assert head_to_head(profile, 4) == {
        (A, B): (6, 3), (A, C): (3, 6), (A, loser): (5, 4), (B, C): (6, 3), (B, loser): (5, 4), (C, loser): (5, 4),
    }
    assert ref_condorcet_loser(m) == loser and smith_set(m) == (A, B, C)
    assert ref_minimax_scores(m, "margins") == [3, 3, 3, 1]
    outcome = minimax(m, SEED)
    assert outcome.details["scores"] == [6, 6, 6, 5] and outcome.winner == loser
    assert outcome.details["winner_tie_broken"] is False
    # No other rule here can do that with this profile, whatever the seed.
    for rule in ("condorcet_irv", "irv", "ranked_pairs", "schulze", "copeland"):
        assert all(tally(rule, 4, rankings=profile, tie_seed=bytes([k])).winner != loser for k in range(1, 20))


# =============================================================================
# Copeland
# =============================================================================


def test_copeland_tennessee():
    # Wikipedia, "Copeland's method", section "Example with Condorcet winner".
    #   Wins-losses: Memphis 0-3, Nashville 3-0, Knoxville 1-2, Chattanooga 2-1.  Nashville wins.
    outcome = copeland(TENNESSEE_PAIRWISE, SEED)
    record = dict(zip(("wins", "losses"), (outcome.details["wins"], outcome.details["losses"])))
    assert [(record["wins"][c], record["losses"][c]) for c in (MEMPHIS, NASHVILLE, KNOXVILLE, CHATTANOOGA)] == [
        (0, 3),
        (3, 0),
        (1, 2),
        (2, 1),
    ]
    assert outcome.ranking == (NASHVILLE, CHATTANOOGA, KNOXVILLE, MEMPHIS) and no_tie(outcome)


def test_copeland_wikipedia_example_without_condorcet_winner():
    # Wikipedia, "Copeland's method", section "Example without Condorcet
    # winner": 31 A>E>C>D>B, 30 B>A>E, 29 C>D>B, 10 D>A>E.  Unlisted
    # candidates count as below the listed ones, as in this package.
    #   A-B 41-59, A-C 71-29, A-D 61-39, A-E 71-0, B-C 30-60, B-D 30-70,
    #   B-E 59-41, C-D 60-10, C-E 29-71, D-E 39-61.
    #   Wins-losses: A 3-1, B 2-2, C 2-2, D 1-3, E 2-2.  A wins.
    profile = ballots((31, "AECDB"), (30, "BAE"), (29, "CDB"), (10, "DAE"))
    assert head_to_head(profile, 5) == {
        (A, B): (41, 59), (A, C): (71, 29), (A, D): (61, 39), (A, E): (71, 0), (B, C): (30, 60),
        (B, D): (30, 70), (B, E): (59, 41), (C, D): (60, 10), (C, E): (29, 71), (D, E): (39, 61),
    }
    outcome = copeland(pairwise_matrix(profile, 5), SEED)
    assert list(zip(outcome.details["wins"], outcome.details["losses"])) == [(3, 1), (2, 2), (2, 2), (1, 3), (2, 2)]
    assert outcome.winner == A and outcome.details["winner_tie_broken"] is False


def test_copeland_lippman_examples():
    # Lippman, "Copeland's Method (Pairwise Comparisons)".
    #   Example 9: 1 A>O>H, 3 A>H>O, 3 O>H>A, 3 H>A>O.  H beats A 6-4 and O
    #   6-4, A beats O 7-3: H 2 points, A 1, O 0.
    h, a, o = 0, 1, 2
    profile = ballots((1, "AOH"), (3, "AHO"), (3, "OHA"), (3, "HAO"), names="HAO")
    assert head_to_head(profile, 3) == {(h, a): (6, 4), (h, o): (6, 4), (a, o): (7, 3)}
    outcome = copeland(pairwise_matrix(profile, 3), SEED)
    assert outcome.details["wins"] == [2, 1, 0] and outcome.winner == h and no_tie(outcome)

    #   Example 10 (the preference schedule of Example 5): A-B 11-9, A-C 3-17,
    #   A-D 10-10, A-E 17-3, B-C 10-10, B-D 9-11, B-E 13-7, C-D 9-11,
    #   C-E 17-3, D-E 17-3.  Points, with half a point for a tie:
    #   A 2.5, B 1.5, C 2.5, D 3.5, E 0.  D wins.
    profile = ballots((3, "BCADE"), (4, "CADBE"), (4, "BDCAE"), (6, "DCAEB"), (2, "BEACD"), (1, "EADBC"))
    m = pairwise_matrix(profile, 5)
    assert head_to_head(profile, 5) == {
        (A, B): (11, 9), (A, C): (3, 17), (A, D): (10, 10), (A, E): (17, 3), (B, C): (10, 10),
        (B, D): (9, 11), (B, E): (13, 7), (C, D): (9, 11), (C, E): (17, 3), (D, E): (17, 3),
    }
    half = Fraction(1, 2)
    assert ref_copeland_scores(m, half) == [Fraction(5, 2), Fraction(3, 2), Fraction(5, 2), Fraction(7, 2), 0]
    outcome = copeland(m, SEED)
    assert outcome.details["scores"] == [1, -1, 1, 3, -4]  # wins minus losses: twice the points, minus 4
    assert outcome.winner == D and outcome.details["winner_tie_broken"] is False

    #   Example 11: 5 D>A>C>B, 5 A>C>B>D, 6 C>B>D>A, 4 B>D>A>C.
    #   A-B 10-10, A-C 14-6, A-D 5-15, B-C 4-16, B-D 15-5, C-D 11-9.
    #   Points: A 1.5, B 1.5, C 2, D 1.  C wins.
    profile = ballots((5, "DACB"), (5, "ACBD"), (6, "CBDA"), (4, "BDAC"))
    m = pairwise_matrix(profile, 4)
    assert head_to_head(profile, 4) == {
        (A, B): (10, 10), (A, C): (14, 6), (A, D): (5, 15), (B, C): (4, 16), (B, D): (15, 5), (C, D): (11, 9),
    }
    assert ref_copeland_scores(m, half) == [Fraction(3, 2), Fraction(3, 2), 2, 1]
    outcome = copeland(m, SEED)
    assert outcome.details["scores"] == [0, 0, 1, -1] and outcome.winner == C
    assert outcome.details["winner_tie_broken"] is False


def test_copeland_consistency_example():
    # Wikipedia, "Consistency criterion", section "Copeland".
    #   Each group alone: won-tied-lost A 3-0-1, B 2-0-2, C 2-0-2, D 2-0-2, E 1-0-3: A wins both.
    #   Together: A 2-0-2, B 3-0-1, C 4-0-0, D 1-0-3, E 0-0-4: C, now the Condorcet winner, wins.
    first = ballots((3, "ADBEC"), (2, "ADECB"), (3, "BACDE"), (3, "CDBEA"), (3, "ECBAD"))
    second = ballots((3, "ADCEB"), (1, "ADEBC"), (3, "BDCEA"), (3, "CABDE"), (3, "EBCAD"))
    alone = [(3, 0, 1), (2, 0, 2), (2, 0, 2), (2, 0, 2), (1, 0, 3)]
    for group in (first, second):
        m = pairwise_matrix(group, 5)
        assert ref_copeland_record(m) == alone
        outcome = copeland(m, SEED)
        assert outcome.winner == A and outcome.details["winner_tie_broken"] is False
    m = pairwise_matrix(first + second, 5)
    assert ref_copeland_record(m) == [(2, 0, 2), (3, 0, 1), (4, 0, 0), (1, 0, 3), (0, 0, 4)]
    assert copeland(m, SEED).winner == C == condorcet_winner(m)


def test_copeland_later_no_harm_example():
    # Wikipedia, "Later-no-harm criterion", section "Copeland".
    #   2 A>B>C>D, 1 B>C>A>D, 1 D>C>B>A: won-tied-lost A 1-2-0, B 2-1-0, C 1-1-1, D 0-0-3.  B wins.
    m = pairwise_matrix(ballots((2, "ABCD"), (1, "BCAD"), (1, "DCBA")), 4)
    assert ref_copeland_record(m) == [(1, 2, 0), (2, 1, 0), (1, 1, 1), (0, 0, 3)]
    assert copeland(m, SEED).winner == B
    #   If the two A voters name only A: A 1-2-0, B 0-3-0, C 0-3-0, D 0-2-1.  A wins.
    m = pairwise_matrix(ballots((2, "A"), (1, "BCAD"), (1, "DCBA")), 4)
    assert ref_copeland_record(m) == [(1, 2, 0), (0, 3, 0), (0, 3, 0), (0, 2, 1)]
    outcome = copeland(m, SEED)
    assert outcome.winner == A and outcome.details["winner_tie_broken"] is False


# =============================================================================
# Borda
# =============================================================================


def test_borda_tennessee():
    # Wikipedia, "Borda count", section "Example" (3, 2, 1, 0 points):
    #   Memphis 126, Nashville 194, Chattanooga 173, Knoxville 107.  Nashville wins.
    assert borda_scores(TENNESSEE, 4) == [126, 194, 173, 107]
    outcome = borda(TENNESSEE_PAIRWISE, SEED)
    assert outcome.details["scores"] == [126, 194, 173, 107]
    assert outcome.ranking == (NASHVILLE, CHATTANOOGA, MEMPHIS, KNOXVILLE) and no_tie(outcome)


def test_borda_wikipedia_small_examples():
    # Wikipedia, "Borda count", the introductory example: two voters
    # A-B-C-D and one voter B-C-D-A give A 6, B 7, C 4, D 1.
    assert borda_scores(ballots((2, "ABCD"), (1, "BCDA")), 4) == [6, 7, 4, 1]
    # Same article, section on truncated ballots: for a ballot that ranks only
    # A then B out of four candidates,
    #   - unranked candidates get nothing and the ranked ones score as on a
    #     complete ballot: A 3, B 2, C 0, D 0   (this package);
    #   - "modified Borda count": A 2, B 1, C 0, D 0;
    #   - the points not handed out are shared: A 3, B 2, C 1/2, D 1/2.
    one = ballots((1, "AB"))
    assert borda_scores(one, 4) == [3, 2, 0, 0] == ref_borda_scores(one, 4, "unranked_zero")
    assert ref_borda_scores(one, 4, "modified") == [2, 1, 0, 0]
    assert ref_borda_scores(one, 4, "averaged") == [3, 2, Fraction(1, 2), Fraction(1, 2)]


def test_borda_does_not_elect_the_candidate_nearest_the_median_voter():
    # Wikipedia, "Borda count", the example of voters and candidates on a
    # line: 11 voters at 0, 1, ..., 10 and candidates A at 5.25, B at 6.25, C
    # at 8.25 and D at 10.25, everyone ranking the candidates by distance.
    #   Pairwise row sums (the Borda scores): A 21 (6 + 7 + 8), B 22 (5 + 8 + 9),
    #   C 17 (4 + 3 + 10), D 6 (3 + 2 + 1).  Borda elects B, although A is
    #   nearest the median voter and beats every other candidate head to head.
    where = {A: 21, B: 25, C: 33, D: 41}  # positions times four, to stay in whole numbers
    profile = [tuple(sorted(where, key=lambda c: abs(where[c] - 4 * voter))) for voter in range(11)]
    m = pairwise_matrix(profile, 4)
    assert m == [[0, 6, 7, 8], [5, 0, 8, 9], [4, 3, 0, 10], [3, 2, 1, 0]]
    assert borda_scores(profile, 4) == [21, 22, 17, 6]
    assert tally("borda", 4, rankings=profile, tie_seed=SEED).winner == B
    assert condorcet_winner(m) == A
    assert is_single_peaked(profile, 4, (A, B, C, D)) and median_peak(profile, (A, B, C, D)) == A
    for rule in ("condorcet_irv", "irv", "ranked_pairs", "schulze", "minimax", "copeland"):
        assert tally(rule, 4, rankings=profile, tie_seed=SEED).winner == A


def test_borda_lippman_examples():
    # Lippman, "Borda Count", Example 8 (4, 3, 2, 1 points; 100 voters):
    #   51 Seattle>Tacoma>Olympia>Puyallup, 25 Tacoma>Puyallup>Olympia>Seattle,
    #   10 Puyallup>Tacoma>Olympia>Seattle, 14 Olympia>Tacoma>Puyallup>Seattle.
    #   Seattle 253, Tacoma 325, Puyallup 194, Olympia 228: Tacoma wins,
    #   although Seattle is the first choice of a majority.
    seattle, tacoma, puyallup, olympia = 0, 1, 2, 3
    profile = ballots((51, "STOP"), (25, "TPOS"), (10, "PTOS"), (14, "OTPS"), names="STPO")
    ours = borda_scores(profile, 4)
    assert [score + 100 for score in ours] == [253, 325, 194, 228]  # 4-3-2-1 is 3-2-1-0 plus a point per ballot
    assert tally("borda", 4, rankings=profile, tie_seed=SEED).winner == tacoma
    for rule in ("condorcet_irv", "irv", "ranked_pairs", "schulze", "minimax", "copeland"):
        assert tally(rule, 4, rankings=profile, tie_seed=SEED).winner == seattle
    # Same chapter, the exercise with ballots that do not rank everybody
    # (3, 2, 1 points, and a candidate left off a ballot gets the 1 point of
    # last place): G 515, M 597, B 563.  That convention is this package's
    # (unranked 0 on a 2-1-0 scale) plus one point per ballot, so the order is the same.
    assert ref_borda_scores(LIPPMAN_TRUNCATED, 3, "one_based_unranked_one") == [515, 597, 563]
    assert borda_scores(LIPPMAN_TRUNCATED, 3) == [515 - 289, 597 - 289, 563 - 289] == [226, 308, 274]
    assert tally("borda", 3, rankings=LIPPMAN_TRUNCATED, tie_seed=SEED).ranking == (1, 2, 0)


def test_borda_later_no_harm_example():
    # Wikipedia, "Later-no-harm criterion", section "Borda count".
    #   3 A>B>C, 2 B>C>A: A 6, B 7, C 2.  B wins.
    assert borda_scores(ballots((3, "ABC"), (2, "BCA")), 3) == [6, 7, 2]
    #   If the three A voters name only A: A 6, B 4, C 2.  A wins.  (The
    #   article scores the truncated ballots as this package does.)
    truncated = ballots((3, "A"), (2, "BCA"))
    assert borda_scores(truncated, 3) == [6, 4, 2]
    assert tally("borda", 3, rankings=truncated, tie_seed=SEED).winner == A


# =============================================================================
# One table: what each rule does with the four real or realistic elections
# =============================================================================


def test_no_seed_is_involved_in_any_published_winner():
    profiles = {
        "tennessee": (TENNESSEE, 4),
        "burlington": (BURLINGTON, 3),
        "alaska": (ALASKA, 3),
        "city council": (CITY_COUNCIL, 3),
    }
    expected = {
        "tennessee": [NASHVILLE, KNOXVILLE, NASHVILLE, NASHVILLE, NASHVILLE, NASHVILLE, NASHVILLE],
        "burlington": [MONTROLL, KISS, MONTROLL, MONTROLL, MONTROLL, MONTROLL, MONTROLL],
        "alaska": [BEGICH, PELTOLA, BEGICH, BEGICH, BEGICH, BEGICH, BEGICH],
        "city council": [DON, KEY, DON, DON, DON, DON, DON],
    }
    rules = ("condorcet_irv", "irv", "ranked_pairs", "schulze", "minimax", "copeland", "borda")
    for name, (profile, n) in profiles.items():
        m = pairwise_matrix(profile, n)
        for rule, winner in zip(rules, expected[name]):
            result = tally(rule, n, rankings=profile, tie_seed=SEED)
            assert result.winner == winner, (name, rule)
            assert result.details["winner_tie_broken"] is False, (name, rule)  # so: the same for every seed
            if rule not in ("condorcet_irv", "irv"):
                for seed in OTHER_SEEDS:
                    assert tally(rule, n, pairwise=m, tie_seed=seed).winner == winner, (name, rule)
