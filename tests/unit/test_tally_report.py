"""explain(): the wording, the object, hostile input, and the vectors the JavaScript twin is tested on."""

import copy
import json
import os
from dataclasses import replace
from pathlib import Path

import pytest

from medivote.errors import TallyError
from medivote.tally import RULES, TallyResult, pairwise_matrix, tally, tie_order
from medivote.tally.analysis import compare_rules, single_peaked_report
from medivote.tally.report import (
    FORMAT_VERSION,
    MAX_NAME_LENGTH,
    MAX_SECTIONS,
    RULE_LABELS,
    TABLES,
    Explanation,
    check_candidate_names,
    explain,
    render_text,
    render_view,
)

from .test_tally_analysis import (
    BULLETS,
    CENTRE_SQUEEZE,
    CYCLE,
    MINIMAX_LOSER,
    OUTSIDE_SMITH,
    SEED,
    SEED_TIE,
    THREE_WAY,
)
from .test_tally_support import random_profile, rng_for

JS_TEST_FILE = Path(__file__).resolve().parents[2] / "web" / "tests" / "tallyview.test.mjs"
BEGIN = "// BEGIN GENERATED VECTORS\n"
END = "// END GENERATED VECTORS\n"

ELLE_DON_KEY = ["Elle", "Don", "Key"]
FOUR = ["Ada", "Ben", "Cy", "Dee"]
FIVE = ["Ada", "Ben", "Cy", "Dee", "Eve"]
# Letters with accents, a wide character and one outside the Basic Multilingual Plane (two UTF-16 units).
SEED_WORDS = "the tie-break seed (a value fixed in advance that puts the candidates in one order, used for every tie)"
UNICODE = ["Zoë Ångström", "陳大文", "D\U0001f600", "Ω"]


def build(rule, n, names, *, rankings=None, pairwise=None, seed=SEED, compare=True, peaked=True):
    result = tally(rule, n, rankings=rankings, pairwise=pairwise, tie_seed=seed)
    comparison = compare_rules(n, rankings=rankings, pairwise=pairwise, tie_seed=seed) if compare else None
    report = single_peaked_report(n, rankings) if peaked and rankings is not None else None
    return explain(result, names, comparison=comparison, single_peaked=report)


def cases():
    """Name -> explanation.  These are also the vectors of web/tests/tallyview.test.mjs."""
    return {
        "centre_squeeze": build("condorcet_irv", 3, ELLE_DON_KEY, rankings=CENTRE_SQUEEZE),
        "centre_squeeze_irv": build("irv", 3, ELLE_DON_KEY, rankings=CENTRE_SQUEEZE),
        "three_way_borda": build("borda", 4, FOUR, rankings=THREE_WAY),
        "unicode_names": build("irv", 4, UNICODE, rankings=THREE_WAY),
        "cycle_copeland": build("copeland", 3, ["A", "B", "C"], rankings=CYCLE),
        "seed_tie_irv": build("irv", 3, ["A", "B", "C"], rankings=SEED_TIE),
        "bullets_borda": build("borda", 3, ["A", "B", "C"], rankings=BULLETS),
        "outside_smith": build("condorcet_irv", 5, FIVE, rankings=OUTSIDE_SMITH),
        "minimax_loser": build("minimax", 4, ["A", "B", "C", "L"], rankings=MINIMAX_LOSER),
        "matrix_only_schulze": build("schulze", 4, FOUR, pairwise=pairwise_matrix(THREE_WAY, 4)),
        "ranked_pairs_plain": build("ranked_pairs", 3, ELLE_DON_KEY, rankings=CENTRE_SQUEEZE, compare=False, peaked=False),
        "no_preferences": build("condorcet_irv", 3, ["A", "B", "C"], rankings=[(), ()]),
        "split_median": build("condorcet_irv", 3, ["A", "B", "C"], rankings=[(0, 1, 2), (2, 1, 0)]),
    }


CASES = cases()


def section(explanation, ident):
    found = [s for s in explanation.to_view()["sections"] if s["id"] == ident]
    assert len(found) == 1, ident
    return found[0]


def lines(explanation, ident):
    part = section(explanation, ident)
    return part["paragraphs"] + part["notes"]


# -- the wording --------------------------------------------------------------


def test_centre_squeeze_explained_in_full():
    text = CASES["centre_squeeze"].to_text()
    assert text.startswith("How this election was counted\n=============================\n\nThe result\n----------\n")
    assert text.endswith("\n") and not text.endswith("\n\n")
    for expected in [
        "Don is elected.",
        "Counting rule used: head-to-head winner, otherwise instant runoff (its name in the software is condorcet_irv).",
        "854 ballots were counted.",
        "Don wins every head-to-head contest (see the table below), and that decided the election.",
        "No tie had to be broken.",
        "Order of finish under this rule: Don, Key, Elle.",
        "Contest     Votes      Result",
        "Elle v Don  342 - 512  Don wins by 170",
        "Elle v Key  342 - 512  Key wins by 170",
        "Don v Key   556 - 298  Don wins by 258",
        "Condorcet winner (the candidate who wins every head-to-head contest): Don.",
        "Condorcet loser (the candidate who loses every head-to-head contest): Elle.",
        "Smith set (the smallest group of candidates who each beat every candidate outside the group): Don.",
        "Closest contests: Don beats Elle by 170; Key beats Elle by 170; Don beats Key by 258.",
        "Round  Elle  Don  Key  Exhausted  Needed to win  Eliminated",
        "1      342   214  298  0          428            Don",
        "2      342   -    512  0          428            -",
        "This count is shown for comparison: the head-to-head result decided the election.",
        "Instant-runoff winner: Key.",
        "Closest elimination: in round 1, Don (214) went out and Key (298) stayed in, a gap of 84.",
        "The instant runoff does not elect Don, who wins every head-to-head contest; it elects Key.",
        "Yes. The counting rules do not all elect the same candidate.",
        "This election used head-to-head winner, otherwise instant runoff, which elects Don.",
        "Key     instant runoff",
        "These ballots are single-peaked on the line Elle - Don - Key.",
        "2                  Don        214",
        "With an even number of voters there are two middle voters; both have Don as first choice.",
        "As the theorem says, Don wins every head-to-head contest among these ballots.",
        "The rule used elected the middle voter's first choice.",
    ]:
        assert expected in text.split("\n"), expected
    used = [line for line in text.split("\n") if "(used)" in line]
    assert len(used) == 1 and used[0].startswith("Don ") and "otherwise instant runoff (used); ranked pairs" in used[0]


def test_when_rules_disagree_the_text_says_so_and_names_the_rule_used():
    for name, rule in [("centre_squeeze_irv", "irv"), ("three_way_borda", "borda"), ("cycle_copeland", "copeland")]:
        explanation = CASES[name]
        said = lines(explanation, "rules")
        assert said[0] == "Yes. The counting rules do not all elect the same candidate."
        winner = explanation.candidates[explanation.facts["winner"]]
        assert said[1] == f"This election used {RULE_LABELS[rule]}, which elects {winner}."
        table = section(explanation, "rules")["table"]
        assert table["columns"] == ["Elects", "Counting rules"] and len(table["rows"]) >= 2
        marked = [row for row in table["rows"] if "(used)" in row[1]]
        assert len(marked) == 1 and marked[0][0] == winner and f"{RULE_LABELS[rule]} (used)" in marked[0][1]
        # Every rule appears exactly once in the table.
        cells = "; ".join(row[1] for row in table["rows"]).replace(" (used)", "").split("; ")
        assert sorted(cells) == sorted(RULE_LABELS.values())
    irv_text = CASES["centre_squeeze_irv"].to_text()
    assert "Note: Key was elected from outside the Smith set." in irv_text
    assert "Note: the rule used did not elect the Condorcet winner, Don." in irv_text
    assert "The rule used elected Key, not the middle voter's first choice." in irv_text
    assert "The default rule (head-to-head winner, otherwise instant runoff) elects Don, who is in the Smith set." in irv_text


def test_three_way_profile_under_borda():
    explanation = CASES["three_way_borda"]
    assert explanation.facts["winner"] == 1
    table = section(explanation, "scores")["table"]
    assert table == {"columns": ["Candidate", "Score"], "rows": [["Ada", "12"], ["Ben", "13"], ["Cy", "6"], ["Dee", "11"]]}
    rows = section(explanation, "rules")["table"]["rows"]
    assert [row[0] for row in rows] == ["Ada", "Dee", "Ben"]
    assert rows[1][1] == "instant runoff" and rows[2][1] == "the Borda count (used)"
    text = explanation.to_text()
    assert "The scores below decided the election." in text
    assert "This count is shown for comparison: the election was decided by the Borda count." in text
    assert "The middle voter along the line has Ada as first choice." in text
    assert "The rule used elected Ben, not the middle voter's first choice." in text
    irv = section(explanation, "irv")["table"]
    assert irv["rows"] == [
        ["1", "1", "3", "0", "3", "0", "4", "Cy"],
        ["2", "1", "3", "-", "3", "0", "4", "Ada"],
        ["3", "-", "3", "-", "4", "0", "4", "-"],
    ]


def test_rules_that_agree_and_a_result_without_extras():
    rankings = [(0, 1, 2)] * 5 + [(1, 0, 2)] * 2
    agreed = build("irv", 3, ["A", "B", "C"], rankings=rankings)
    assert lines(agreed, "rules")[0] == (
        "No. Every counting rule that could be applied elects A, so the choice of rule made no difference to who won."
    )
    assert len(section(agreed, "rules")["table"]["rows"]) == 1
    plain = CASES["ranked_pairs_plain"]
    assert [s["id"] for s in plain.sections] == ["result", "pairwise", "irv"]
    assert plain.facts["comparison"] is None and plain.facts["single_peaked"] is None
    assert "The head-to-head contests below decided the election." in plain.to_text()


def test_cycle_and_seed_ties_are_explained():
    cycle = CASES["cycle_copeland"]
    text = cycle.to_text()
    assert "Condorcet winner (the candidate who wins every head-to-head contest): there is none." in text
    assert "Condorcet loser (the candidate who loses every head-to-head contest): there is none." in text
    assert "outside the group): A, B and C." in text
    assert "An exact tie had to be broken, and that may have decided who won." in text
    assert f"Ties are broken by {SEED_WORDS}." in text
    winner = "ABC"[tie_order(3, SEED)[0]]
    assert f"{winner} is elected." in text
    assert "may have decided the winner: Copeland's method" in text
    assert "These ballots are not single-peaked: no line fits all of them" in text
    assert "The best line found, A - B - C, fits 7 of the 9 ballots (77.8%). Every possible line was tried." in text
    assert section(cycle, "median")["table"] is None

    tie = CASES["seed_tie_irv"]
    text = tie.to_text()
    order = tie_order(3, SEED)
    out, stays = ("C", "B") if order.index(1) < order.index(2) else ("B", "C")
    assert f"Round 1: a tie for the fewest votes was settled by {SEED_WORDS}; {out} was eliminated." in text
    assert f"Closest elimination: in round 1, {out} (3) went out and {stays} (3) stayed in, an exact tie." in text
    assert "B v C    3 - 3  tie" in text.split("\n")
    assert "Closest contests: B and C tie; " in text
    assert "No ballot ranks every candidate, so there is nothing to check." in text
    assert "left out of this check" not in text
    assert "No ballot ranks every candidate, so there is nothing to check." in CASES["no_preferences"].to_text()
    empty = build("condorcet_irv", 3, ["A", "B", "C"], rankings=[])
    assert "There are no ballots, so there is nothing to check." in empty.to_text()
    assert "0 ballots were counted." in empty.to_text()


def test_a_tie_lower_down_is_distinguished_from_a_tie_for_the_win():
    rankings = [(0, 1, 2, 3)] * 3 + [(0, 2, 1, 3)] * 3  # A wins outright; B and C tie behind
    explanation = build("borda", 4, FOUR, rankings=rankings)
    assert explanation.facts["tie_broken"] is True and explanation.facts["winner_tie_broken"] is False
    text = explanation.to_text()
    assert "An exact tie further down the order was broken" in text and "It did not affect who won." in text
    assert "may have decided who won" not in text


def test_warnings_for_a_winner_outside_the_smith_set_and_a_condorcet_loser():
    outside = CASES["outside_smith"].to_text()
    assert "Dee is elected." in outside
    assert "No candidate wins every head-to-head contest, so the instant runoff below decided the election." in outside
    assert "outside the group): Ada, Ben and Cy." in outside
    assert "Note: Dee was elected from outside the Smith set." in outside
    assert "This count decided the election, because no candidate wins every head-to-head contest." in outside
    loser = CASES["minimax_loser"].to_text()
    assert "L is elected." in loser
    assert "Warning: L was elected but loses every head-to-head contest." in loser
    assert "Note: L was elected from outside the Smith set." in loser
    bullets = CASES["bullets_borda"].to_text()
    assert "Warning: C was elected but loses every head-to-head contest." in bullets
    assert "5 of the 11 ballots do not rank every candidate and are left out of this check; it describes the other 6 only." in bullets
    assert "their first choices differ: " in bullets and "As expected, no candidate wins every head-to-head contest" in bullets
    for text in (CASES["centre_squeeze"].to_text(), CASES["three_way_borda"].to_text()):
        assert "Warning" not in text and "WARNING" not in text


def test_matrix_only_and_no_preferences():
    matrix = CASES["matrix_only_schulze"]
    assert [s["id"] for s in matrix.sections] == ["result", "pairwise", "rules"]
    text = matrix.to_text()
    assert "Only the head-to-head totals were supplied, not the ballots themselves; they account for at least 7 ballots." in text
    assert (
        "Not counted, because they need the ballots themselves and only the head-to-head totals were supplied: "
        "head-to-head winner, otherwise instant runoff; instant runoff."
    ) in text
    assert "Instant runoff, round by round" not in text
    nobody = CASES["no_preferences"]
    text = nobody.to_text()
    assert "There is no winner: no ballot prefers any candidate to another." in text
    assert "The instant runoff has no winner: no ballot ranks anybody." in text
    assert "Every counting rule that could be applied elects nobody" in text
    assert section(nobody, "rules")["table"]["rows"][0][0] == "nobody"
    assert "Order of finish" not in text and not any(line.endswith(" is elected.") for line in text.split("\n"))


def test_split_median_is_stated_with_its_convention():
    text = CASES["split_median"].to_text()
    assert "With an even number of voters there are two middle voters, and their first choices differ: " in text
    assert "These two candidates tie each other, so the theorem promises no head-to-head winner." in text
    assert "As expected, no candidate wins every head-to-head contest among these ballots." in text
    assert "The rule used elected" not in text


def test_a_disagreement_with_the_theorem_would_be_shouted_not_hidden():
    result = tally("condorcet_irv", 3, rankings=CENTRE_SQUEEZE, tie_seed=SEED)
    honest = single_peaked_report(3, CENTRE_SQUEEZE)
    assert honest.matches_theorem is True
    broken = replace(honest, matches_theorem=False)
    text = explain(result, ELLE_DON_KEY, single_peaked=broken).to_text()
    assert "WARNING: the count does not agree with the theorem: it finds Don as head-to-head winner." in text
    assert "As the theorem says" not in text


def test_every_term_of_art_comes_with_its_definition():
    for name, explanation in CASES.items():
        text = explanation.to_text()
        for term, definition in [
            ("Condorcet winner", "Condorcet winner (the candidate who wins every head-to-head contest)"),
            ("Condorcet loser", "Condorcet loser (the candidate who loses every head-to-head contest)"),
            ("Smith set", "Smith set (the smallest group of candidates who each beat every candidate outside the group)"),
            ("single-peaked", "Ballots are single-peaked when the candidates can be placed on one line"),
            ("median voter theorem", "The median voter theorem says that"),
            ("exhausted", "A ballot with nobody left on it is exhausted and stops counting."),
            ("tie-break seed", SEED_WORDS),
            ("head-to-head", "Every pair of candidates is compared separately"),
        ]:
            if term in text:
                assert definition in text, (name, term)
        for rule in RULES:  # internal names appear only where the rule used is introduced
            assert text.count(rule + ")") <= 1, (name, rule)


# -- the object ---------------------------------------------------------------


def strict_json(value):
    """Only what JSON has, with no floats and no tuples."""
    if value is None or isinstance(value, (bool, str)):
        return True
    if isinstance(value, int):
        return abs(value) < 2**53
    if type(value) is list:
        return all(strict_json(item) for item in value)
    if type(value) is dict:
        return all(type(key) is str and strict_json(item) for key, item in value.items())
    return False


@pytest.mark.parametrize("name", sorted(CASES))
def test_object_is_json_ready_stable_and_renders_to_the_same_text(name):
    explanation = CASES[name]
    obj = explanation.to_obj()
    assert strict_json(obj)
    assert set(obj) == {"candidates", "facts", "rule_labels", "sections", "title", "version"}
    assert obj["version"] == FORMAT_VERSION == 1 and obj["rule_labels"] == RULE_LABELS
    encoded = json.dumps(obj, sort_keys=True)
    assert json.loads(encoded) == obj
    assert render_text(json.loads(encoded)) == explanation.to_text() == render_view(obj)["text"]
    assert cases()[name].to_obj() == obj  # built again from scratch: identical
    # A fresh copy every time: changing one does not change the explanation.
    obj["facts"]["pairwise"][0][1] = 999
    obj["sections"][0]["paragraphs"].append("x")
    obj["candidates"][0] = "Mallory"
    assert json.dumps(explanation.to_obj(), sort_keys=True) == encoded
    view = explanation.to_view()
    assert set(view) == {"sections", "text", "title"}
    for part in view["sections"]:
        assert set(part) == {"heading", "id", "notes", "paragraphs", "table"}
        if part["table"] is not None:
            assert all(len(row) == len(part["table"]["columns"]) for row in part["table"]["rows"])
    for line in view["text"].split("\n"):
        assert line == line.rstrip(), "no trailing spaces"


def test_facts_repeat_the_result_and_nothing_is_recounted_differently():
    rng = rng_for("report-facts")
    for _ in range(60):
        n = rng.randint(2, 5)
        rankings = random_profile(rng, n, rng.randint(0, 12))
        names = [f"Candidate {k}" for k in range(n)]
        seed = bytes([rng.randrange(256)]) + b"x"
        for rule in RULES:
            result = tally(rule, n, rankings=rankings, tie_seed=seed)
            comparison = compare_rules(n, rankings=rankings, tie_seed=seed)
            explanation = explain(result, names, comparison=comparison, single_peaked=single_peaked_report(n, rankings))
            facts = explanation.facts
            assert facts["rule"] == rule and facts["winner"] == result.winner
            assert facts["ranking"] == list(result.ranking) and facts["ballots"] == len(rankings)
            assert facts["pairwise"] == [list(row) for row in result.pairwise]
            assert facts["condorcet_winner"] == result.condorcet_winner == comparison.condorcet_winner
            assert facts["condorcet_loser"] == comparison.condorcet_loser
            assert facts["smith_set"] == list(comparison.smith_set)
            assert facts["irv"]["rounds"] == result.details["irv"]["rounds"] and facts["irv_winner"] == result.irv_winner
            assert facts["tie_broken"] == result.tie_broken
            assert facts["winner_tie_broken"] == result.details["winner_tie_broken"]
            text = explanation.to_text()
            assert text == render_text(explanation.to_obj())
            if result.winner is not None:
                assert f"{names[result.winner]} is elected." in text
            agree = "No. Every counting rule" in text
            assert agree == comparison.rules_agree == ("Yes. The counting rules do not all elect" not in text)


def test_explanation_does_not_depend_on_ballot_order():
    rng = rng_for("report-order")
    rankings = random_profile(rng, 4, 20)
    shuffled = list(rankings)
    rng.shuffle(shuffled)
    assert build("condorcet_irv", 4, FOUR, rankings=rankings).to_obj() == build("condorcet_irv", 4, FOUR, rankings=shuffled).to_obj()


def test_many_long_names_still_render():
    names = [f"{k:02d} " + "n" * (MAX_NAME_LENGTH - 3) for k in range(64)]
    rankings = [tuple(range(64)), tuple(reversed(range(64))), tuple(range(64))]
    explanation = build("condorcet_irv", 64, names, rankings=rankings)
    text = explanation.to_text()
    assert f"{names[0]} is elected." in text and len(section(explanation, "pairwise")["table"]["rows"]) == 2016


# -- hostile input to explain() ------------------------------------------------


def test_names_are_checked():
    result = tally("irv", 3, rankings=CENTRE_SQUEEZE, tie_seed=SEED)
    bad = [
        None,
        "EDK",
        ["Elle", "Don"],
        ["Elle", "Don", "Key", "Extra"],
        ["Elle", "Don", "Don"],
        ["Elle", "Don", ""],
        ["Elle", "Don", " Key"],
        ["Elle", "Don", "Key "],
        ["Elle", "Don", "K\ney"],
        ["Elle", "Don", "K\tey"],
        ["Elle", "Don", "K ey"],
        ["Elle", "Don", "K​ey"],
        ["Elle", "Don", "K ey"],
        ["Elle", "Don", "\ud800"],
        ["Elle", "Don", "x" * (MAX_NAME_LENGTH + 1)],
        ["Elle", "Don", 3],
        ["Elle", "Don", b"Key"],
    ]
    for names in bad:
        with pytest.raises(TallyError):
            explain(result, names)
    assert check_candidate_names(("Elle", "Don", "x" * MAX_NAME_LENGTH), 3)[2] == "x" * MAX_NAME_LENGTH
    assert explain(result, ("Elle", "Don", "\U0001f600" * MAX_NAME_LENGTH)).candidates[2] == "\U0001f600" * MAX_NAME_LENGTH


def test_a_tampered_result_is_refused():
    result = tally("condorcet_irv", 3, rankings=CENTRE_SQUEEZE, tie_seed=SEED)
    borda = tally("borda", 3, rankings=CENTRE_SQUEEZE, tie_seed=SEED)
    assert isinstance(explain(result, ELLE_DON_KEY), Explanation)
    irv_record = copy.deepcopy(result.details["irv"])
    irv_record["rounds"][0]["counts"][0] = 343
    changes = [
        {"rule": "plurality"},
        {"rule": 7},
        {"n_candidates": 4},
        {"n_candidates": True},
        {"ballots": -1},
        {"ballots": True},
        {"ballots": 854.0},
        {"winner": 3},
        {"winner": True},
        {"winner": 0},  # the ranking no longer starts with the winner
        {"winner": None},  # a ranking without a winner
        {"ranking": (1, 2)},
        {"ranking": (1, 2, 2)},
        {"ranking": (1, 2, "0")},
        {"ranking": "120"},
        {"pairwise": ((0, 342, 342), (512, 0, 556))},
        {"pairwise": ((0, 9, 0), (0, 0, 9), (9, 0, 0))},
        {"condorcet_winner": 2},
        {"condorcet_winner": None},
        {"pairwise": ((0, 512, 342), (342, 0, 556), (512, 298, 0))},  # another matrix: the winner no longer fits
        {"irv_winner": 0},
        {"irv_winner": 1},
        {"irv_winner": None},
        {"irv_winner": 5},
        {"tie_broken": 0},
        {"details": {**result.details, "winner_tie_broken": "no"}},
        {"details": {k: v for k, v in result.details.items() if k != "winner_tie_broken"}},
        {"details": {**result.details, "irv": irv_record}},
        {"details": {**result.details, "irv": "none"}},
        {"details": {k: v for k, v in result.details.items() if k != "irv"}},  # an instant-runoff winner without a count
        {"details": None},
    ]
    for change in changes:
        with pytest.raises(TallyError):
            explain(replace(result, **change), ELLE_DON_KEY)
    for details in (
        {**borda.details, "scores": [1, 2]},
        {**borda.details, "scores": [1, 2, 2.5]},
        {**borda.details, "scores": [1, 2, True]},
        {k: v for k, v in borda.details.items() if k != "scores"},
    ):
        with pytest.raises(TallyError):
            explain(replace(borda, details=details), ELLE_DON_KEY)
    for not_a_result in (None, result.to_obj(), "result"):
        with pytest.raises(TallyError):
            explain(not_a_result, ELLE_DON_KEY)
    assert isinstance(result, TallyResult)


def test_a_comparison_or_report_from_another_election_is_refused():
    result = tally("irv", 3, rankings=SEED_TIE, tie_seed=SEED)
    names = ["A", "B", "C"]
    good = compare_rules(3, rankings=SEED_TIE, tie_seed=SEED)
    assert "rules" in [s["id"] for s in explain(result, names, comparison=good).sections]
    # Other ballots, another number of candidates, not a comparison at all.
    for other in (
        compare_rules(3, rankings=CYCLE, tie_seed=SEED),
        compare_rules(4, rankings=THREE_WAY, tie_seed=SEED),
        good.to_obj(),
        "comparison",
    ):
        with pytest.raises(TallyError):
            explain(result, names, comparison=other)
    # The same ballots with a seed that breaks the tie the other way.
    flipped = next(
        c for c in (compare_rules(3, rankings=SEED_TIE, tie_seed=seed) for seed in (b"a", b"b", b"c", b"d", b"e", b"f"))
        if c.winner_under("irv").winner != result.winner
    )
    with pytest.raises(TallyError):
        explain(result, names, comparison=flipped)
    for other in (
        single_peaked_report(3, CYCLE),  # 9 ballots, not 10
        single_peaked_report(4, THREE_WAY),
        single_peaked_report(3, SEED_TIE).to_obj(),
        7,
    ):
        with pytest.raises(TallyError):
            explain(result, names, single_peaked=other)
    # Same number of complete ballots, another Condorcet winner.
    squeeze = tally("irv", 3, rankings=CENTRE_SQUEEZE, tie_seed=SEED)
    mirrored = [(2, 0, 1)] * 342 + [(0, 1, 2)] * 214 + [(1, 0, 2)] * 298
    with pytest.raises(TallyError):
        explain(squeeze, ELLE_DON_KEY, single_peaked=single_peaked_report(3, mirrored))


# -- hostile input to render_view() -------------------------------------------


def fresh(name="centre_squeeze"):
    return CASES[name].to_obj()


def refused(obj):
    with pytest.raises(TallyError):
        render_view(obj)
    with pytest.raises(TallyError):
        render_text(obj)


def test_envelope_is_checked_strictly():
    for value in (None, 7, "text", [], json.dumps(fresh())):
        refused(value)
    for key in ("candidates", "facts", "rule_labels", "sections", "title", "version"):
        obj = fresh()
        del obj[key]
        refused(obj)
    refused({**fresh(), "extra": 1})
    for version in (0, 2, "1", True, None, 1.5):
        refused({**fresh(), "version": version})
    for title in ("", " padded", "two\nlines", "tab\there", 7, None, "x" * 81, "bell\x07"):
        refused({**fresh(), "title": title})
    for facts in (None, [], "facts", 7, {1: 2}):
        refused({**fresh(), "facts": facts})
    for sections in (None, {}, [], "sections", [fresh()["sections"][0]] * (MAX_SECTIONS + 1)):
        refused({**fresh(), "sections": sections})
    names = fresh()["candidates"]
    for candidates in (None, tuple(names), names[:1], [names[0], names[0], names[2]], names[:2], [*names, "Extra"], ["a\nb", *names[1:]]):
        refused({**fresh(), "candidates": candidates})
    for change in (
        lambda labels: labels.pop("irv"),
        lambda labels: labels.update(plurality="most votes"),
        lambda labels: labels.update(irv=""),
        lambda labels: labels.update(irv="two\nlines"),
        lambda labels: labels.update(irv=7),
    ):
        obj = fresh()
        change(obj["rule_labels"])
        refused(obj)
    refused({**fresh(), "rule_labels": None})


def test_sections_are_checked_strictly():
    def edit(change):
        obj = fresh()
        change(obj["sections"][1])
        return obj

    for change in (
        lambda s: s.pop("notes"),
        lambda s: s.update(extra=1),
        lambda s: s.update(heading="two\nlines"),
        lambda s: s.update(heading=""),
        lambda s: s.update(id=7),
        lambda s: s.update(paragraphs="text"),
        lambda s: s.update(paragraphs=["fine", "not\nfine"]),
        lambda s: s.update(paragraphs=[7]),
        lambda s: s.update(paragraphs=["x"] * 257),
        lambda s: s.update(notes=[""]),
        lambda s: s.update(notes=None),
        lambda s: s.update(notes=["x" * 8193]),
        lambda s: s.update(table="secrets"),
        lambda s: s.update(table=7),
        lambda s: s.update(table=["pairwise"]),
    ):
        refused(edit(change))
    for junk in (None, [], "section"):
        obj = fresh()
        obj["sections"][1] = junk
        refused(obj)
    plain = edit(lambda s: s.update(table=None))
    assert render_view(plain)["sections"][1]["table"] is None
    assert set(TABLES) == {s["table"] for case in CASES.values() for s in case.sections if s["table"]}


def test_a_table_the_facts_cannot_support_is_refused():
    def edit(name, change):
        obj = fresh(name)
        change(obj["facts"])
        return obj

    squeeze = [
        lambda f: f.pop("pairwise"),
        lambda f: f.update(pairwise=f["pairwise"][:2]),
        lambda f: f["pairwise"].__setitem__(0, [0, 1]),
        lambda f: f["pairwise"][0].__setitem__(1, -1),
        lambda f: f["pairwise"][0].__setitem__(1, 1.5),
        lambda f: f["pairwise"][0].__setitem__(1, "342"),
        lambda f: f["pairwise"][0].__setitem__(1, True),
        lambda f: f["pairwise"][0].__setitem__(1, 2**40 + 1),
        lambda f: f["pairwise"][1].__setitem__(1, 1),
        lambda f: f["pairwise"][0].__setitem__(1, 2**40),
        lambda f: f.update(irv=None),
        lambda f: f["irv"].update(rounds=[]),
        lambda f: f["irv"].update(rounds=[f["irv"]["rounds"][0]] * 4),
        lambda f: f["irv"]["rounds"].__setitem__(0, None),
        lambda f: f["irv"]["rounds"][0].update(counts=[1, 2]),
        lambda f: f["irv"]["rounds"][0]["counts"].__setitem__(0, "342"),
        lambda f: f["irv"]["rounds"][0].update(eliminated=3),
        lambda f: f["irv"]["rounds"][0].update(eliminated=-1),
        lambda f: f["irv"]["rounds"][0].update(eliminated="Don"),
        lambda f: f["irv"]["rounds"][0].update(eliminated=True),
        lambda f: f["irv"]["rounds"][0].update(exhausted=2**53),
        lambda f: f["irv"]["rounds"][0].pop("threshold"),
        lambda f: f["irv"]["rounds"][0].update(round=None),
        lambda f: f.update(comparison=None),
        lambda f: f["comparison"]["groups"][0].update(winner=9),
        lambda f: f["comparison"]["groups"][0]["rules"].append("plurality"),
        lambda f: f["comparison"]["groups"][0].update(rules="irv"),
        lambda f: f["comparison"].update(groups=[f["comparison"]["groups"][0]] * 8),
        lambda f: f.update(single_peaked=None),
        lambda f: f["single_peaked"].update(axis=[0, 1]),
        lambda f: f["single_peaked"]["axis"].__setitem__(0, 5),
        lambda f: f["single_peaked"].update(peak_counts=[]),
        lambda f: f["single_peaked"]["peak_counts"].__setitem__(0, None),
    ]
    for change in squeeze:
        refused(edit("centre_squeeze", change))
    for change in (
        lambda f: f.update(scores=None),
        lambda f: f["scores"].pop(),
        lambda f: f["scores"].__setitem__(0, "twelve"),
        lambda f: f["scores"].__setitem__(0, 0.5),
    ):
        refused(edit("three_way_borda", change))
    # The tables are built from the facts: change a fact and the table follows.
    changed = fresh()
    changed["facts"]["pairwise"][0][1], changed["facts"]["pairwise"][1][0] = 600, 254
    assert "Elle v Don  600 - 254  Elle wins by 346" in render_text(changed)


# -- the JavaScript vectors ---------------------------------------------------


def vector_block():
    out = [BEGIN, "const VECTORS = [\n"]
    for name, explanation in CASES.items():
        view = explanation.to_view()
        vector = {
            "name": name,
            "obj": explanation.to_obj(),
            "tables": [part["table"] for part in view["sections"]],
            "text": view["text"],
        }
        out.append("  " + json.dumps(vector, ensure_ascii=True, sort_keys=True, separators=(",", ":")) + ",\n")
    out.append("];\n")
    out.append(END)
    return "".join(out)


def test_javascript_vectors_are_current():
    """web/tests/tallyview.test.mjs must hold exactly what Python produces today.

    The JavaScript tests then check that tallyview.mjs turns each object into
    the same text and tables.  After a deliberate change of wording or
    layout, run this test once with MEDIVOTE_REGEN_TALLYVIEW=1.
    """
    source = JS_TEST_FILE.read_text(encoding="utf-8")
    assert source.count(BEGIN) == 1 and source.count(END) == 1
    head, rest = source.split(BEGIN)
    _, tail = rest.split(END)
    wanted = head + vector_block() + tail
    if os.environ.get("MEDIVOTE_REGEN_TALLYVIEW") == "1" and wanted != source:
        JS_TEST_FILE.write_text(wanted, encoding="utf-8")
        source = JS_TEST_FILE.read_text(encoding="utf-8")
    assert source == wanted, "the vectors in web/tests/tallyview.test.mjs are out of date"
    # And the block really is JSON that says what Python says.
    body = source.split(BEGIN)[1].split(END)[0]
    rows = [line.strip().rstrip(",") for line in body.splitlines()[1:-1]]
    decoded = [json.loads(row) for row in rows]
    assert [vector["name"] for vector in decoded] == list(CASES)
    for vector in decoded:
        assert render_text(vector["obj"]) == vector["text"] == CASES[vector["name"]].to_text()
    assert body.isascii()
