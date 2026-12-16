"""``medivote tally``: counting a ballots file offline, and how the rule changes the outcome."""
import json

import pytest

from medivote.cli import cmd_tally
from medivote.tally import RULES, tally

from .test_cli_main import cli_environment, fails, no_terminal, ok, ok_json, run  # noqa: F401  (fixtures)

# The centre squeeze: Bob beats Alice 5:4 and Carol 6:3 head to head, but has the fewest
# first choices, so instant runoff eliminates Bob first and elects Alice.
SQUEEZE = """\
# nine voters, three candidates
Alice > Bob > Carol
Alice > Bob > Carol
Alice > Bob > Carol
Alice > Bob > Carol
Carol > Bob > Alice
Carol > Bob > Alice
Carol > Bob > Alice

Bob > Alice > Carol   # the centre
Bob > Alice > Carol
"""
SQUEEZE_RANKINGS = [(0, 1, 2)] * 4 + [(2, 1, 0)] * 3 + [(1, 0, 2)] * 2
NAMES = "Alice,Bob,Carol"


def field(out, name):
    lines = [line for line in out.splitlines() if line.startswith(name + ": ")]
    assert len(lines) == 1, out
    return lines[0][len(name) + 2 :]


def ballots_file(tmp_path, text=SQUEEZE, name="ballots.txt"):
    path = tmp_path / name
    path.write_bytes(text.encode("utf-8") if isinstance(text, str) else text)
    return path


def count(capsys, tmp_path, rule, *extra, text=SQUEEZE, candidates=NAMES, seed=("--allow-unseeded",)):
    return run(capsys, "tally", "run", "--rule", rule, "--candidates", candidates, "--ballots", ballots_file(tmp_path, text), *seed, *extra)


# -- the point of the command ------------------------------------------------


def test_instant_runoff_and_the_condorcet_winner_differ_on_the_same_ballots(capsys, tmp_path):
    code, irv_out, err = count(capsys, tmp_path, "irv")
    assert code == 0 and err == ""
    assert field(irv_out, "winner") == "Alice" and field(irv_out, "rule") == "irv" and field(irv_out, "ballots") == "9"
    assert field(irv_out, "condorcet winner") == "Bob" and field(irv_out, "instant-runoff winner") == "Alice"
    assert field(irv_out, "instant runoff agrees with the condorcet winner").startswith("NO")
    code, out, err = count(capsys, tmp_path, "condorcet_irv")
    assert code == 0 and field(out, "winner") == "Bob" and field(out, "ranking") == "Bob > Alice > Carol"
    # whichever rule decides, both winners and the disagreement are reported
    assert field(out, "condorcet winner") == "Bob" and field(out, "instant-runoff winner") == "Alice"
    assert field(out, "instant runoff agrees with the condorcet winner").startswith("NO")
    assert field(out, "tie-break order decided something") == "no"


def test_the_pairwise_table_is_printed_row_over_column(capsys, tmp_path):
    out = count(capsys, tmp_path, "irv")[1]
    table = out[out.index("pairwise") :].splitlines()
    assert [line.split() for line in table[1:5]] == [
        ["Alice", "Bob", "Carol"],
        ["Alice", "-", "4", "6"],
        ["Bob", "5", "-", "6"],
        ["Carol", "3", "3", "-"],
    ]
    assert len({len(line) for line in table[1:5]}) == 1  # aligned


@pytest.mark.parametrize("rule", RULES)
def test_every_rule_matches_the_tally_package_exactly(capsys, tmp_path, rule):
    obj = json.loads(count(capsys, tmp_path, rule, "--json")[1])
    expected = tally(rule, 3, rankings=SQUEEZE_RANKINGS, allow_unseeded=True)
    assert obj == {"candidates": ["Alice", "Bob", "Carol"], "result": expected.to_obj()}
    out = count(capsys, tmp_path, rule)[1]
    assert field(out, "winner") == ["Alice", "Bob", "Carol"][expected.winner]
    if rule != "irv":
        assert field(out, "winner") == "Bob"  # every Condorcet rule, and Borda here, elects the centre


def test_a_seed_is_required_and_is_passed_on(capsys, tmp_path):
    out, err = fails(capsys, "tally", "run", "--rule", "irv", "--candidates", NAMES, "--ballots", ballots_file(tmp_path), code=2, match="--seed HEX")
    assert out == ""
    tie = "A > B\nB > A\n"
    winners = set()
    for seed in ("00", "01", "02", "03", "04", "05", "06", "07"):
        code, out, err = count(capsys, tmp_path, "irv", text=tie, candidates="A,B", seed=("--seed", seed))
        assert code == 0 and field(out, "tie-break order decided something") == "yes" and field(out, "tie-break seed") == "given"
        expected = tally("irv", 2, rankings=[(0, 1), (1, 0)], tie_seed=bytes.fromhex(seed))
        assert field(out, "winner") == "AB"[expected.winner]
        winners.add(field(out, "winner"))
    assert winners == {"A", "B"}  # the seed really decides
    code, out, err = count(capsys, tmp_path, "irv", text=tie, candidates="A,B")
    assert code == 0 and field(out, "tie-break seed").startswith("none")
    assert field(out, "condorcet winner") == "(none)" and field(out, "instant runoff agrees with the condorcet winner").startswith("not applicable")
    for bad in ("", "0", "zz", "AB", "0x01", "ab" * 1025):
        assert count(capsys, tmp_path, "irv", seed=("--seed", bad))[0] == 2
    assert count(capsys, tmp_path, "irv", seed=("--seed", "00", "--allow-unseeded"))[0] == 2


# -- the ballots file --------------------------------------------------------


def test_names_numbers_spaces_comments_and_truncated_rankings(capsys, tmp_path):
    text = (
        "# header\n"
        "  Ann Lee>Bob>C  \n"
        "3 > 1\r\n"
        "\t2\n"
        "   # nothing but a comment\n"
        "Bob > Ann Lee # trailing comment > C\n"
        "\n"
        "C"
    )
    obj = json.loads(count(capsys, tmp_path, "borda", "--json", text=text, candidates=" Ann Lee , Bob,C")[1])
    assert obj["candidates"] == ["Ann Lee", "Bob", "C"]
    expected = tally("borda", 3, rankings=[(0, 1, 2), (2, 0), (1,), (1, 0), (2,)], allow_unseeded=True)
    assert obj["result"] == expected.to_obj() and obj["result"]["ballots"] == 5


def test_a_byte_order_mark_is_not_part_of_the_first_name(capsys, tmp_path):
    code, out, err = count(capsys, tmp_path, "irv", text="\ufeffAlice > Bob\nAlice\n")
    assert code == 0 and field(out, "ballots") == "2" and field(out, "winner") == "Alice"
    code, out, err = count(capsys, tmp_path, "irv", text="Bob\n\ufeffAlice > Bob\n")  # anywhere else it is just a wrong name
    assert code == 1 and "line 2" in err


def test_no_ballots_means_no_winner_not_a_made_up_one(capsys, tmp_path):
    code, out, err = count(capsys, tmp_path, "condorcet_irv", text="# nobody voted\n\n")
    assert code == 0 and field(out, "ballots") == "0" and field(out, "winner") == "(none)"
    assert field(out, "ranking") == "(none)" and "no ballot prefers anyone" in out


@pytest.mark.parametrize(
    "text, match",
    [
        ("Alice > Dave\n", "line 1: 'Dave' is not a candidate"),
        ("Alice\nBob > alice\n", "line 2: 'alice' is not a candidate"),
        ("Alice > Bob > Alice\n", "line 1: 'Alice' is ranked twice"),
        ("Alice > 1\n", "line 1: '1' is ranked twice"),
        ("\n\nAlice > > Bob\n", "line 3: nothing between two '>'"),
        ("> Alice\n", "line 1: nothing between two '>'"),
        ("Alice >\n", "line 1: nothing between two '>'"),
        ("Alice > 0\n", "line 1: '0' is not a candidate"),
        ("Alice > 4\n", "line 1: '4' is not a candidate"),
        ("Alice > -1\n", "line 1: '-1' is not a candidate"),
        ("Alice > ٢\n", "is not a candidate"),
        ("Alice > 0002\n", "is not a candidate"),
        ("Alice, Bob, Carol\n", "is not a candidate"),
        ("Alice > Bob\x1b[2J\n", "line 1: 'Bob\\x1b[2J' is not a candidate"),
    ],
)
def test_a_bad_line_fails_the_whole_count_and_is_named(capsys, tmp_path, text, match):
    """A ballot that cannot be read is never dropped silently: that would change the result."""
    code, out, err = count(capsys, tmp_path, "irv", text="Bob > Carol\n" * 0 + text)
    assert code == 1 and out == "" and match in err and err.count("\n") == 1 and "\x1b" not in err


def test_unreadable_ballot_files(capsys, tmp_path):
    base = ["tally", "run", "--rule", "irv", "--candidates", NAMES, "--allow-unseeded", "--ballots"]
    fails(capsys, *base, tmp_path / "missing.txt", match="could not read the ballots file")
    fails(capsys, *base, tmp_path, match="could not read the ballots file")
    fails(capsys, *base, ballots_file(tmp_path, b"Alice > Bob\n\xff\xfe\n"), match="is not UTF-8 text")


def test_an_oversized_ballots_file_is_refused(capsys, tmp_path, monkeypatch):
    monkeypatch.setattr(cmd_tally, "MAX_BALLOT_FILE_BYTES", 100)
    assert count(capsys, tmp_path, "irv", text="Alice > Bob\n" * 8)[0] == 0
    code, out, err = count(capsys, tmp_path, "irv", text="Alice > Bob\n" * 9)
    assert code == 1 and "is larger than 100 bytes" in err


@pytest.mark.parametrize(
    "candidates, match",
    [
        ("Alice", "between 2 and 64 names"),
        ("", "between 2 and 64 names"),
        (",".join(f"c{i}" for i in range(65)), "between 2 and 64 names"),
        ("Alice,,Bob", "empty name"),
        ("Alice, ,Bob", "empty name"),
        ("Alice,Bob,Alice", "same candidate twice"),
        ("Alice,Bob, Alice ", "same candidate twice"),
        ("Alice,2", "is a number"),
        ("Alice,٢", "is a number"),
        ("Alice,B>C", "contains '>' or '#'"),
        ("Alice,#1", "contains '>' or '#'"),
        ("Alice," + "x" * 201, "longer than 200"),
    ],
)
def test_bad_candidate_lists_are_usage_errors(capsys, tmp_path, candidates, match):
    code, out, err = count(capsys, tmp_path, "irv", candidates=candidates)
    assert code == 2 and match in err and err.count("\n") == 1


def test_sixty_four_candidates_and_numbers(capsys, tmp_path):
    names = [f"c{i}" for i in range(1, 65)]
    text = " > ".join(str(i) for i in range(64, 0, -1)) + "\n64 > c1\n"
    obj = json.loads(count(capsys, tmp_path, "schulze", "--json", text=text, candidates=",".join(names))[1])
    assert obj["result"]["winner"] == 63 and obj["result"]["ballots"] == 2


def test_hostile_candidate_names_cannot_forge_output(capsys, tmp_path):
    evil = "Eve\x1b[31m"
    code, out, err = count(capsys, tmp_path, "irv", text=f"{evil} > Bob\n", candidates=f"{evil},Bob")
    assert code == 0 and "\x1b" not in out and field(out, "winner") == "Eve\\x1b[31m"
    assert json.loads(count(capsys, tmp_path, "irv", "--json", text=f"{evil} > Bob\n", candidates=f"{evil},Bob")[1])["candidates"][0] == evil


# -- tally rules -------------------------------------------------------------


def test_rules_lists_every_rule_on_one_line(capsys):
    out = ok(capsys, "tally", "rules")
    lines = out.splitlines()
    assert [line.split()[0] for line in lines] == list(RULES)
    assert "needs rankings" in lines[0] and "(the default)" in lines[0] and "needs pairwise matrix" in lines[2]
    assert set(cmd_tally.RULE_SUMMARIES) == set(RULES)
    rows = ok_json(capsys, "tally", "rules")["rules"]
    assert [row["rule"] for row in rows] == list(RULES)
    assert [row["rule"] for row in rows if row["default"]] == ["condorcet_irv"]
    assert [row["rule"] for row in rows if row["needs"] == "rankings"] == ["condorcet_irv", "irv"]
