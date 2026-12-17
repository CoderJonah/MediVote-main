"""explain(): the wording, the object, hostile input, and the vectors the JavaScript twin is tested on."""

import copy
import json
import os
import re
from dataclasses import replace
from pathlib import Path

import pytest

from medivote.errors import TallyError
from medivote.tally import RULES, TallyResult, analysis, irv, pairwise_matrix, tally, tie_order
from medivote.tally.analysis import compare_rules, irv_rounds, single_peaked_report, tie_report, winner_agreement
from medivote.tally.report import (
    AGREEMENT_HEADING,
    FORMAT_VERSION,
    MAX_NAME_LENGTH,
    MAX_SECTIONS,
    RULE_LABELS,
    TABLES,
    Explanation,
    agreement_paragraph,
    check_candidate_names,
    explain,
    render_text,
    render_view,
)

from .test_tally_analysis import (
    BULLETS,
    CENTRE_SQUEEZE,
    CYCLE,
    EARLIER_TIE,
    EXHAUSTING,
    MINIMAX_LOSER,
    NARROWED_TIE,
    OUTSIDE_SMITH,
    SEED,
    SEED_TIE,
    SEEDS,
    THREE_WAY,
)
from .test_tally_support import (
    naive_condorcet_winner,
    naive_pairwise,
    random_profile,
    random_single_peaked_profile,
    reference_tie_order,
    rng_for,
)

JS_TEST_FILE = Path(__file__).resolve().parents[2] / "web" / "tests" / "tallyview.test.mjs"
BEGIN = "// BEGIN GENERATED VECTORS\n"
END = "// END GENERATED VECTORS\n"

ELLE_DON_KEY = ["Elle", "Don", "Key"]
FOUR = ["Ada", "Ben", "Cy", "Dee"]
FIVE = ["Ada", "Ben", "Cy", "Dee", "Eve"]
# Letters with accents, a wide character and one outside the Basic Multilingual Plane (two UTF-16 units).
SEED_WORDS = "the tie-break seed (a value fixed in advance that puts the candidates in one order, used for every tie)"
UNICODE = ["Zoë Ångström", "陳大文", "D\U0001f600", "Ω"]


def build(rule, n, names, *, rankings=None, pairwise=None, seed=SEED, compare=True, peaked=True, ties=True):
    result = tally(rule, n, rankings=rankings, pairwise=pairwise, tie_seed=seed)
    comparison = compare_rules(n, rankings=rankings, pairwise=pairwise, tie_seed=seed) if compare else None
    report = single_peaked_report(n, rankings) if peaked and rankings is not None else None
    tied = tie_report(n, rankings=rankings, pairwise=pairwise, tie_seed=seed) if ties else None
    return explain(result, names, comparison=comparison, single_peaked=report, ties=tied)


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
        "ranked_pairs_plain": build(
            "ranked_pairs", 3, ELLE_DON_KEY, rankings=CENTRE_SQUEEZE, compare=False, peaked=False, ties=False
        ),
        "narrowed_tie": build("condorcet_irv", 4, FOUR, rankings=NARROWED_TIE),
        "exhausting_irv": build("irv", 3, ["A", "B", "C"], rankings=EXHAUSTING),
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
        f"Nothing under this rule was decided by {SEED_WORDS}.",  # round 4 review: was "No tie had to be broken"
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
    assert [s["id"] for s in plain.sections] == ["result", "agreement", "pairwise", "irv"]
    assert plain.facts["comparison"] is None and plain.facts["single_peaked"] is None and plain.facts["ties"] is None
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
    assert (
        f"Round 1: B and C tied for the fewest votes (3 each). The tie was settled by {SEED_WORDS}: "
        f"the tied candidate who comes last in that order goes out. {out} was eliminated."
    ) in text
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
    assert f"An exact tie was broken by {SEED_WORDS}. It did not affect who won." in text  # round 4: not "further down"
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
    assert [s["id"] for s in matrix.sections] == ["result", "agreement", "pairwise", "rules", "ties"]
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
            ("tie-break order", SEED_WORDS),
            # Round 4 review: the term is defined by where the candidate stands, and claimed only when proved.
            ("centre squeeze", "stands between"),
            ("called a centre squeeze;", "on a line that fits every ballot, this is called a centre squeeze; "),
            ("this is what is called a centre squeeze", "Here every ballot fits one line of the candidates, "),
            ("head-to-head", "Every pair of candidates is compared separately"),
        ]:
            if term in text:
                assert definition in text, (name, term)
        for rule in RULES:  # internal names appear only where the rule used is introduced
            assert text.count(rule + ")") <= 1, (name, rule)


# -- head-to-head winner against instant-runoff winner: the one paragraph -------

USED = 'This election used the rule "{}", which elected {}.'


def agreement(explanation):
    part = section(explanation, "agreement")
    assert part["heading"] == AGREEMENT_HEADING and part["table"] is None and part["notes"] == []
    assert len(part["paragraphs"]) == 1
    return part["paragraphs"][0]


def test_agreement_paragraph_for_each_case_word_for_word():
    squeeze = (
        "No, they are different people. Don wins every head-to-head contest, but the instant runoff eliminated "
        "Don in round 1, with 214 votes, the fewest of the 3 candidates still in the race, and went on to elect Key. "
        "Yet 556 ballots prefer Don to Key and only 298 "
        "the reverse. This means the counting rule decides this election: a rule that elects the head-to-head "
        "winner whenever there is one elects Don, and a plain instant runoff elects Key. An instant runoff looks "
        "only at the candidate each ballot currently counts for, so it can eliminate a candidate who would beat "
        "each of the others one against one. "
    )
    # Round 4 review: "centre squeeze" is asserted only where the single-peaked report proves it ...
    proven = (
        "Here every ballot fits one line of the candidates, Elle - Don - Key, and Don stands between other "
        "candidates on it: this is what is called a centre squeeze. "
    )
    # ... and otherwise defined, with a plain statement that it was not checked (or not found).
    not_checked = (
        "When the candidate passed over stands between the others on a line that fits every ballot, this is "
        "called a centre squeeze; that was not checked for this explanation. "
    )
    assert agreement(CASES["centre_squeeze"]) == squeeze + proven + USED.format(
        "head-to-head winner, otherwise instant runoff", "Don"
    )
    assert agreement(CASES["centre_squeeze_irv"]) == squeeze + proven + USED.format("instant runoff", "Key")
    squeeze += not_checked if CASES["ranked_pairs_plain"].facts["single_peaked"] is None else proven
    assert agreement(CASES["ranked_pairs_plain"]) == squeeze + USED.format("ranked pairs", "Don")
    # The rule used can elect a third candidate: Borda elects Ben, neither Ada nor Dee.  One vote: singular.
    three_way = agreement(CASES["three_way_borda"])
    assert three_way.startswith(
        "No, they are different people. Ada wins every head-to-head contest, but the instant runoff eliminated "
        "Ada in round 2, with 1 vote, the fewest of the 3 candidates still in the race, and went on to elect Dee. "
        "Yet 4 ballots prefer Ada to Dee and only 3 the reverse. "
    )
    assert three_way.endswith(USED.format("the Borda count", "Ben"))
    same = build("irv", 3, ["A", "B", "C"], rankings=[(0, 1, 2)] * 5 + [(1, 0, 2)] * 2)
    assert agreement(same) == (
        "Yes, they are the same person. A wins every head-to-head contest and also wins the instant runoff. "
        + USED.format("instant runoff", "A")
    )
    assert agreement(CASES["cycle_copeland"]) == (
        "There is no head-to-head winner to compare with: no candidate wins every head-to-head contest. "
        "The instant runoff elects A. " + USED.format("Copeland's method", "ABC"[tie_order(3, SEED)[0]])
    )
    assert agreement(CASES["no_preferences"]) == (
        "There is nothing to compare: no ballot prefers any candidate to another, so there is no head-to-head "
        "winner and no instant-runoff winner. " + USED.format("head-to-head winner, otherwise instant runoff", "nobody")
    )
    assert agreement(CASES["matrix_only_schulze"]) == (
        "They cannot be compared here: only the head-to-head totals were supplied, and an instant runoff needs "
        "the ballots themselves. Ada wins every head-to-head contest. " + USED.format("the Schulze method", "Ada")
    )
    no_winner = build("minimax", 3, ["A", "B", "C"], pairwise=pairwise_matrix(CYCLE, 3))
    assert "the ballots themselves. No candidate wins every head-to-head contest. This election used" in agreement(
        no_winner
    )
    # The section comes second, straight after the result, in every explanation.
    for explanation in CASES.values():
        assert [s["id"] for s in explanation.sections][:2] == ["result", "agreement"]
        assert agreement(explanation) in explanation.to_text()
        assert explanation.to_obj()["sections"][1]["paragraphs"] == [agreement(explanation)]


NAME = r"(Q\d)"
PATTERNS = {
    "different": re.compile(
        rf"^No, they are different people\. {NAME} wins every head-to-head contest, but the instant runoff "
        rf"eliminated \1 in round (\d+), with (\d+) votes?, (?:the fewest|tied for the fewest) of the \d+ "
        rf"candidates still in the race, and went on to elect {NAME}\. Yet (\d+) ballots? "
        r"prefers? \1 to \4 and only (\d+) the reverse\. This means the counting rule decides this election: a "
        r"rule that elects the head-to-head winner whenever there is one elects \1, and a plain instant runoff "
        r"elects \4\. An instant runoff looks only at the candidate each ballot currently counts for, so it can "
        r"eliminate a candidate who would beat each of the others one against one\. When the candidate passed over "
        r"stands between the others on a line that fits every ballot, this is called a centre squeeze; that was "
        r"not checked for this explanation\. $"
    ),
    "same": re.compile(
        rf"^Yes, they are the same person\. {NAME} wins every head-to-head contest and also wins the instant "
        r"runoff\. $"
    ),
    "no_condorcet_winner": re.compile(
        r"^There is no head-to-head winner to compare with: no candidate wins every head-to-head contest\. "
        rf"The instant runoff elects {NAME}\. $"
    ),
    "no_preferences": re.compile(
        r"^There is nothing to compare: no ballot prefers any candidate to another, so there is no head-to-head "
        r"winner and no instant-runoff winner\. $"
    ),
    "no_runoff_count": re.compile(
        r"^They cannot be compared here: only the head-to-head totals were supplied, and an instant runoff needs "
        rf"the ballots themselves\. (?:{NAME} wins|No candidate wins) every head-to-head contest\. $"
    ),
}


def votes_by_hand(rankings, standing, candidate):
    """Ballots whose highest-ranked candidate still standing is ``candidate``."""
    return sum(1 for ballot in rankings if next((c for c in ballot if c in standing), None) == candidate)


@pytest.mark.parametrize("n", [2, 3, 4, 5, 6])
def test_agreement_paragraph_claims_nothing_false_on_random_elections(n):
    """Every wording branch, taken apart and checked against a recount made here, not by the report.

    Head-to-head figures come from ``naive_pairwise`` (test support, independent of the package); the round in
    which the instant runoff drops a candidate is re-derived by following the ballots through the eliminations.
    """
    rng = rng_for(f"report-agreement-{n}")
    names = [f"Q{k}" for k in range(n)]
    seen = dict.fromkeys(PATTERNS, 0)
    for trial in range(210):
        if trial % 3 == 0:
            _, rankings = random_single_peaked_profile(rng, n, rng.randint(1, 25))
        else:
            rankings = random_profile(rng, n, rng.randint(0, 14))
        seed = SEEDS[trial % len(SEEDS)]
        rule = RULES[trial % len(RULES)]
        m = naive_pairwise(rankings, n)
        champion = naive_condorcet_winner(m)
        if trial % 5 == 4 and rule not in ("condorcet_irv", "irv"):
            result = tally(rule, n, pairwise=m, tie_seed=seed)
            runoff_rounds = None
        else:
            result = tally(rule, n, rankings=rankings, tie_seed=seed)
            runoff_rounds = irv(rankings, n, seed).rounds
        explanation = explain(result, names)
        text = agreement(explanation)
        used = USED.format(RULE_LABELS[rule], "nobody" if result.winner is None else names[result.winner])
        assert text.endswith(used)
        body = text[: -len(used)]
        matched = {status: pattern.match(body) for status, pattern in PATTERNS.items() if pattern.match(body)}
        assert len(matched) == 1, body
        (status, found), = matched.items()
        seen[status] += 1
        assert status == explanation.facts["agreement"]["status"]
        runoff = None if runoff_rounds is None else irv(rankings, n, seed).winner
        if status == "no_runoff_count":
            assert runoff_rounds is None
            assert found.group(1) == (None if champion is None else names[champion])
        elif status == "no_preferences":
            assert runoff_rounds is not None and not any(any(row) for row in m) and runoff is None
        elif status == "no_condorcet_winner":
            assert champion is None and found.group(1) == names[runoff]
        elif status == "same":
            assert champion is not None and found.group(1) == names[champion] == names[runoff]
        else:
            x, y = names.index(found.group(1)), names.index(found.group(4))
            assert (x, y) == (champion, runoff) and x != y
            round_number, votes = int(found.group(2)), int(found.group(3))
            gone = [r.eliminated for r in runoff_rounds]
            assert gone[round_number - 1] == x
            standing = set(range(n)) - set(gone[: round_number - 1])
            assert votes_by_hand(rankings, standing, x) == votes
            assert (int(found.group(5)), int(found.group(6))) == (m[x][y], m[y][x]) and m[x][y] > m[y][x]
            assert ("1 vote," in body) == (votes == 1) and ("1 ballot prefers" in body) == (m[x][y] == 1)
            # "a rule that elects the head-to-head winner whenever there is one elects X, plain instant runoff Y"
            assert tally("condorcet_irv", n, rankings=rankings, tie_seed=seed).winner == x
            assert tally("irv", n, rankings=rankings, tie_seed=seed).winner == y
    assert seen["same"] > 20 and seen["no_runoff_count"] > 10 and seen["no_preferences"] > 0
    assert (seen["different"] > 2 and seen["no_condorcet_winner"] > 5) or n == 2


def test_agreement_paragraph_refuses_facts_that_contradict_each_other():
    facts = CASES["centre_squeeze"].to_obj()["facts"]
    assert agreement_paragraph(facts, ELLE_DON_KEY) == agreement(CASES["centre_squeeze"])
    for change in (
        {"status": "same"},  # "the same person" with two different winners
        {"status": "different", "irv_winner": 1},
        {"status": "no_condorcet_winner", "irv_winner": None},
        {"status": "same", "condorcet_winner": None, "irv_winner": None},
        {"status": "tie"},
    ):
        bad = copy.deepcopy(facts)
        bad["agreement"].update(change)
        with pytest.raises(TallyError):
            agreement_paragraph(bad, ELLE_DON_KEY)


def test_transfers_are_told_in_words():
    assert "After round 1, Don was eliminated and Don's 214 ballots moved: 214 to Key." in lines(
        CASES["centre_squeeze"], "irv"
    )
    three_way = lines(CASES["three_way_borda"], "irv")
    assert "After round 1, Cy was eliminated with no votes, so no ballot moved." in three_way
    assert "After round 2, Ada was eliminated and Ada's 1 ballot moved: 1 to Dee." in three_way
    exhausting = CASES["exhausting_irv"]
    assert (
        "After round 1, A was eliminated and A's 2 ballots moved: 2 to nobody "
        "(exhausted: nobody still in the race is ranked on them)."
    ) in lines(exhausting, "irv")
    assert section(exhausting, "irv")["table"]["rows"] == [["1", "2", "3", "4", "0", "5", "A"], ["2", "-", "3", "4", "2", "4", "-"]]
    assert exhausting.facts["irv"]["transfers"] == [
        {"eliminated": 0, "exhausted": 2, "round": 1, "to": [None, 0, 0], "votes": 2}
    ]
    narrowed = lines(CASES["narrowed_tie"], "irv")
    assert "After round 1, Dee was eliminated and Dee's 2 ballots moved: 1 to Ada; 1 to Ben." in narrowed
    # Every elimination is told, in every explanation that has a count.
    for explanation in CASES.values():
        if explanation.facts["irv"] is not None:
            told = [line for line in lines(explanation, "irv") if line.startswith("After round ")]
            assert len(told) == len(explanation.facts["irv"]["rounds"]) - 1


def test_ties_and_how_the_seed_broke_them():
    order = tie_order(4, SEED)
    out, stays = sorted((0, 1), key=order.index, reverse=True)
    narrowed = CASES["narrowed_tie"]
    assert (
        "Round 2: Ada, Ben and Cy tied for the fewest votes (4 each). The votes in earlier rounds left Ada and Ben "
        f"tied. The tie was settled by {SEED_WORDS}: the tied candidate who comes last in that order goes out. "
        f"{FOUR[out]} was eliminated."
    ) in lines(narrowed, "irv")
    first, second = sorted((FOUR[stays], "Cy"), key=FOUR.index)
    assert (
        f"Round 3: {first} and {second} tied for the fewest votes (4 each). The tie was settled by the votes in "
        f"earlier rounds; {FOUR[stays]} was eliminated."
    ) in lines(narrowed, "irv")
    ties = section(narrowed, "ties")
    assert ties["heading"] == "Ties and the tie-break order" and ties["table"] is None
    assert ties["paragraphs"] == [
        f"Whenever candidates are exactly tied, the tie is broken by {SEED_WORDS}. "
        "The candidate earlier in that order gets the better outcome.",
        "For this election the order is: " + ", ".join(FOUR[c] for c in order) + ".",
    ]
    assert ties["notes"][0] == "Head-to-head ties: Ada and Ben; Ada and Cy; Ben and Cy."
    assert ties["notes"][1] == (
        f"Instant runoff, round 2: the order among the tied candidates is {FOUR[stays]}, {FOUR[out]}; "
        f"{FOUR[out]} comes last and was eliminated."
    )
    assert ties["notes"][2].startswith("The order decided something in the outcome under: head-to-head winner,")
    assert ties["notes"][3].startswith("It may have decided who won under: ")
    quiet = section(CASES["centre_squeeze"], "ties")
    assert quiet["notes"] == [
        "No pair of candidates ties head to head.",
        "No counting rule that could be applied needed the order.",
    ]
    # A tie below the winner only: the order decided a place, not the winner.
    rankings = [(0, 1, 2, 3)] * 3 + [(0, 2, 1, 3)] * 3
    lower = section(build("borda", 4, FOUR, rankings=rankings), "ties")["notes"]
    assert lower[0] == "Head-to-head ties: Ben and Cy." and lower[-1] == "It did not decide who won under any of them."
    earlier = build("irv", 3, ["A", "B", "C"], rankings=EARLIER_TIE)
    assert (
        "Round 2: A and B tied for the fewest votes (3 each). The tie was settled by the votes in earlier rounds; "
        "B was eliminated."
    ) in lines(earlier, "irv")
    assert not any(note.startswith("Instant runoff, round") for note in section(earlier, "ties")["notes"])


def test_a_tie_report_from_another_election_or_seed_is_refused():
    result = tally("irv", 4, rankings=NARROWED_TIE, tie_seed=SEED)
    good = tie_report(4, rankings=NARROWED_TIE, tie_seed=SEED)
    assert "ties" in [s["id"] for s in explain(result, FOUR, ties=good).sections]
    flipped = next(
        report
        for report in (tie_report(4, rankings=NARROWED_TIE, tie_seed=seed) for seed in SEEDS)
        if report.irv_ties != good.irv_ties
    )
    # Each of these is a well-formed tie report, just not this election's.
    for other in (
        flipped,
        replace(good, order=tuple(reversed(good.order))),  # the eliminated candidate would not be last
        replace(good, pairwise_ties=()),
        replace(good, irv_ties=()),
        replace(good, rules=tuple(replace(entry, tie_broken=False) for entry in good.rules)),
        replace(good, rules=()),
        tie_report(3, rankings=SEED_TIE, tie_seed=SEED),
        tie_report(4, rankings=THREE_WAY, tie_seed=SEED),
        tie_report(4, pairwise=pairwise_matrix(NARROWED_TIE, 4), tie_seed=SEED),  # no instant-runoff ties in it
        good.to_obj(),
        "ties",
    ):
        with pytest.raises(TallyError):
            explain(result, FOUR, ties=other)
    with pytest.raises(TallyError):  # and one that is not well formed cannot even be built
        replace(good, order=(0, 1, 2, 2))


def test_text_and_object_are_deterministic():
    for name, explanation in CASES.items():
        again = cases()[name]
        assert again.to_text() == explanation.to_text()
        assert json.dumps(again.to_obj(), sort_keys=True) == json.dumps(explanation.to_obj(), sort_keys=True)
    # The rule used, the winner, the pairwise table and the rounds are in both forms.
    squeeze = CASES["centre_squeeze_irv"]
    facts, text = squeeze.to_obj()["facts"], squeeze.to_text()
    assert (facts["rule"], facts["winner"], facts["irv_winner"], facts["condorcet_winner"]) == ("irv", 2, 2, 1)
    assert facts["pairwise"] == [[0, 342, 342], [512, 0, 556], [512, 298, 0]]
    assert [r["counts"] for r in facts["irv"]["rounds"]] == [[342, 214, 298], [342, None, 512]]
    for expected in (
        "Counting rule used: instant runoff (its name in the software is irv).",
        "Key is elected.",
        "Don v Key   556 - 298  Don wins by 258",
        "1      342   214  298  0          428            Don",
        "2      342   -    512  0          428            -",
    ):
        assert expected in text.split("\n")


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
            explanation = explain(
                result,
                names,
                comparison=comparison,
                single_peaked=single_peaked_report(n, rankings),
                ties=tie_report(n, rankings=rankings, tie_seed=seed),
            )
            facts = explanation.facts
            assert facts["agreement"] == winner_agreement(result).to_obj()
            assert facts["ties"]["order"] == list(reference_tie_order(n, seed))
            assert [move["eliminated"] for move in facts["irv"]["transfers"]] == [
                r["eliminated"] for r in irv_rounds(result)[:-1]
            ]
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


def test_a_winner_the_rule_cannot_have_elected_is_refused():
    """Otherwise the text would say, of the wrong candidate, "wins every head-to-head contest"."""
    names = ELLE_DON_KEY
    for rule in ("condorcet_irv", "ranked_pairs", "schulze", "minimax", "copeland"):
        result = tally(rule, 3, rankings=CENTRE_SQUEEZE, tie_seed=SEED)
        assert result.winner == 1 and "Don is elected." in explain(result, names).to_text()
        with pytest.raises(TallyError):  # Key, who loses to Don head to head
            explain(replace(result, winner=2, ranking=(2, 1, 0)), names)
    runoff = tally("irv", 3, rankings=CENTRE_SQUEEZE, tie_seed=SEED)
    assert runoff.winner == 2
    with pytest.raises(TallyError):  # the instant runoff elected Key, not Don
        explain(replace(runoff, winner=1, ranking=(1, 2, 0)), names)
    # Without a head-to-head winner the default rule elects whoever the instant runoff elects.
    cycle = tally("condorcet_irv", 3, rankings=CYCLE, tie_seed=SEED)
    assert cycle.winner == cycle.irv_winner == 0
    with pytest.raises(TallyError):
        explain(replace(cycle, winner=1, ranking=(1, 0, 2)), ["A", "B", "C"])
    # A winner without a single preference, and preferences without a winner.
    blank = tally("borda", 3, rankings=[(), ()], tie_seed=SEED)
    assert blank.winner is None
    with pytest.raises(TallyError):
        explain(replace(blank, winner=0, ranking=(0, 1, 2)), names)
    borda = tally("borda", 3, rankings=CENTRE_SQUEEZE, tie_seed=SEED)
    with pytest.raises(TallyError):
        explain(replace(borda, winner=None, ranking=()), names)
    # A ranking rule with the instant-runoff count taken away.
    stripped = {k: v for k, v in cycle.details.items() if k != "irv"}
    with pytest.raises(TallyError):
        explain(replace(cycle, irv_winner=None, winners_agree=None, details=stripped), ["A", "B", "C"])
    squeeze = tally("condorcet_irv", 3, rankings=CENTRE_SQUEEZE, tie_seed=SEED)  # here the winner would still fit
    stripped = {k: v for k, v in squeeze.details.items() if k != "irv"}
    with pytest.raises(TallyError, match="needs the instant-runoff count"):
        explain(replace(squeeze, irv_winner=None, winners_agree=None, details=stripped), names)
    # Borda may elect someone other than the head-to-head winner: that is not refused.
    assert "Ben is elected." in CASES["three_way_borda"].to_text()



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


def test_a_comparison_that_contradicts_the_figures_is_refused():
    names = ELLE_DON_KEY
    result = tally("condorcet_irv", 3, rankings=CENTRE_SQUEEZE, tie_seed=SEED)
    good = compare_rules(3, rankings=CENTRE_SQUEEZE, tie_seed=SEED)
    assert explain(result, names, comparison=good).facts["comparison"] == good.to_obj()

    def with_winner(rule, winner):
        rules = tuple(replace(entry, winner=winner) if entry.rule == rule else entry for entry in good.rules)
        groups = analysis._group(rules)
        return replace(good, rules=rules, groups=groups, rules_agree=len(groups) == 1)

    for forged in (
        replace(good, condorcet_winner=None),
        replace(good, condorcet_winner=2),
        replace(good, condorcet_loser=None),
        replace(good, smith_set=(0, 1, 2)),
        with_winner("schulze", 2),  # Don wins every contest: Schulze cannot elect Key
        with_winner("minimax", 0),
        with_winner("irv", 1),  # the rounds elect Key
        with_winner("copeland", None),
        compare_rules(3, pairwise=pairwise_matrix(CENTRE_SQUEEZE, 3), tie_seed=SEED),  # would say "not counted"
    ):
        with pytest.raises(TallyError):
            explain(result, names, comparison=forged)
    # Borda's winner cannot be checked without a recount: that one is taken on trust, as documented.
    assert explain(result, names, comparison=with_winner("borda", 0)).facts["comparison"]["rules_agree"] is False
    # A matrix-only result with a comparison made from ballots is the same mismatch the other way round.
    from_matrix = tally("schulze", 3, pairwise=pairwise_matrix(CENTRE_SQUEEZE, 3), tie_seed=SEED)
    with pytest.raises(TallyError):
        explain(from_matrix, names, comparison=good)
    # Under Borda with no Borda tie, a tie in the instant runoff shown for comparison is not "this rule's" tie.
    # Borda scores 12, 8, 4: no tie.  First choices 4, 2, 2: the runoff has to break a tie between B and C.
    rankings = [(0, 1, 2)] * 4 + [(1, 0, 2)] * 2 + [(2, 0, 1)] * 2
    borda = build("borda", 3, ["A", "B", "C"], rankings=rankings)
    assert borda.facts["scores"] == [12, 8, 4] and borda.facts["tie_broken"] is False
    assert f"Nothing under this rule was decided by {SEED_WORDS}." in lines(borda, "result")
    assert any(line.startswith("Round 1: B and C tied for the fewest votes (2 each).") for line in lines(borda, "irv"))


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
    for title in ("", " padded", "two\nlines", "tab\there", 7, None, "x" * (MAX_NAME_LENGTH + 1), "bell\x07"):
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
    if source != wanted:  # not ``assert ==``: pytest would spend ten seconds on a diff of two 190 kB strings
        pytest.fail("the vectors in web/tests/tallyview.test.mjs are out of date")
    # And the block really is JSON that says what Python says.
    body = source.split(BEGIN)[1].split(END)[0]
    rows = [line.strip().rstrip(",") for line in body.splitlines()[1:-1]]
    decoded = [json.loads(row) for row in rows]
    assert [vector["name"] for vector in decoded] == list(CASES)
    for vector in decoded:
        assert render_text(vector["obj"]) == vector["text"] == CASES[vector["name"]].to_text()
    assert body.isascii()
