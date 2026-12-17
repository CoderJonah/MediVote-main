"""The quickstart document, typed by a program: two whole elections through the real commands.

``docs/QUICKSTART.md`` is the only source of the commands.  The slow tests
here run ``examples/local_election.py``, which reads the document and runs
every ``sh run`` block as real processes (``python -m medivote ...``, four
of them nodes that run side by side on 127.0.0.1), and then check what
happened from the record that script writes:

* both elections end tallied, and the result the chain proved equals a
  tally computed here, directly, from the rankings this file chose;
* the audit of each election ran in a directory that held nothing but the
  genesis document and the exported record, and verified;
* all eight node runs ended with exit status 0 on SIGTERM, quickly;
* every ``medivote`` command that appears anywhere in the document was run;
* no password and no secret key is in any output, argument or readable file.

The fast tests check the document's form without running it: every command
stands in a block that is run, the blocks are valid shell, and the runner
refuses what it does not understand instead of skipping it.

Nothing is left running whatever fails: the script and its nodes are one
process group, killed in a ``finally``; a session fixture kills any group
this file started that is somehow still there.
"""

import importlib.util
import json
import os
import pathlib
import shutil
import signal
import stat
import subprocess
import sys
import time

import pytest

from medivote.crypto import keystore
from medivote.tally import pairwise_matrix, tally

REPO = pathlib.Path(__file__).resolve().parents[2]
EXAMPLE = REPO / "examples" / "local_election.py"
DOCUMENT = REPO / "docs" / "QUICKSTART.md"

PASSWORD = "Walkthrough-Password-7f3e91c2"
#: The two waiting times the test gives the document (it says 1200 and 300 for a person typing).
SETUP_SECONDS = int(os.environ.get("MEDIVOTE_WALKTHROUGH_SETUP_SECONDS", "40"))
VOTING_SECONDS = int(os.environ.get("MEDIVOTE_WALKTHROUGH_VOTING_SECONDS", "15"))
#: The whole run must end within this; the script and its nodes are killed after it.
RUN_BOUND_SECONDS = 180 + 2 * max(0, SETUP_SECONDS - 40) + 2 * max(0, VOTING_SECONDS - 15)
#: Each node must be gone this soon after SIGTERM.
STOP_BOUND_SECONDS = 15.0

CANDIDATES = ("Alice", "Bob", "Carol", "Dave")
#: The rankings this test chose, by voter.  The document's vote commands must carry exactly these.
RANKINGS = {
    1: {  # encrypted_ranking, condorcet_irv: a short ranking (voter 3) and a blank ballot (voter 4)
        1: ("Alice", "Bob", "Carol", "Dave"),
        2: ("Alice", "Carol", "Bob", "Dave"),
        3: ("Bob", "Alice"),
        4: (),
        5: ("Alice", "Bob", "Dave", "Carol"),
    },
    2: {  # pairwise, ranked_pairs: complete rankings only
        1: ("Alice", "Bob", "Carol", "Dave"),
        2: ("Bob", "Carol", "Alice", "Dave"),
        3: ("Carol", "Bob", "Alice", "Dave"),
        4: ("Bob", "Alice", "Carol", "Dave"),
        5: ("Dave", "Carol", "Bob", "Alice"),
    },
}
RULES = {1: "condorcet_irv", 2: "ranked_pairs"}
MODES = {1: "encrypted_ranking", 2: "pairwise"}
WINNERS = {1: "Alice", 2: "Bob"}
ELECTION_VARIABLE = {1: "ELECTION", 2: "ELECTION2"}


def _load_example():
    spec = importlib.util.spec_from_file_location("medivote_example_local_election", EXAMPLE)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


example = _load_example()

_GROUPS = []  # process groups this file started


def _kill_group(pgid):
    """SIGKILL a process group; True if there was still something to kill."""
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        return False
    return True


@pytest.fixture(scope="session", autouse=True)
def nothing_left_running():
    """The safety net: at the end of the session no process of this file's runs is alive."""
    yield
    survivors = [pgid for pgid in _GROUPS if _kill_group(pgid)]
    killed_here = example.kill_everything()
    assert survivors == [] and killed_here == 0, "processes were left running and had to be killed"


# -- the document's form (fast) ------------------------------------------------------------------------


def document():
    return DOCUMENT.read_text(encoding="utf-8")


def flatten(statements):
    for statement in statements:
        yield statement
        yield from flatten(statement.body)


def runnable_statements(text):
    return [statement for _, statements in example.document_statements(text) for statement in flatten(statements)]


def test_every_command_in_the_document_stands_in_a_block_that_is_run():
    text = document()
    written = example.commands_in_document(text)
    runnable = {statement.line: statement for statement in runnable_statements(text) if statement.command.startswith("medivote ")}
    assert len(written) > 60
    for line, command in written:
        assert line in runnable, f"docs/QUICKSTART.md line {line} is a command that no test runs: {command}"
        assert runnable[line].command.split()[:3] == command[command.index("medivote ") :].split()[:3]
    assert sorted(runnable) == sorted(line for line, _ in written)


def test_a_command_outside_a_run_block_is_noticed():
    """The check above fails for a document with a command in a block that is not run."""
    text = document() + "\n```sh\nmedivote keys passwd keys/admin.key\n```\n"
    written = example.commands_in_document(text)
    runnable = {statement.line for statement in runnable_statements(text)}
    assert [command for line, command in written if line not in runnable] == ["medivote keys passwd keys/admin.key"]
    # ... also when it hides in a substitution, a loop or a block of another kind.
    for hidden in ("X=$(medivote keys show keys/admin.key)", "until medivote node status node1; do sleep 1; done"):
        text = document() + f"\n```text\n{hidden}\n```\n"
        missed = [command for line, command in example.commands_in_document(text) if line not in runnable]
        assert missed == [hidden]


def test_the_document_covers_every_step_the_owner_would_take():
    text = document()
    commands = [statement.command.split()[1:3] for statement in runnable_statements(text) if statement.command.startswith("medivote ")]
    for group, command in [
        ("keys", "new"), ("keys", "show"), ("genesis", "init"), ("genesis", "show"), ("node", "init"), ("node", "run"),
        ("node", "status"), ("election", "create"), ("election", "status"), ("election", "trustee-step"),
        ("election", "registration"), ("election", "roll-add"), ("election", "roll-seal"), ("election", "vote"),
        ("election", "verify-vote"), ("election", "decrypt"), ("election", "result"), ("audit", "export"), ("audit", "verify"),
    ]:  # fmt: skip
        assert [group, command] in commands, f"the document never runs 'medivote {group} {command}'"
    kinds = [statement.kind for _, statements in example.document_statements(text) for statement in statements]
    assert kinds.count("stop") == 2  # the nodes are stopped after each part
    assert text.count('"ballot_mode": "encrypted_ranking"') == 1 and text.count('"ballot_mode": "pairwise"') == 1
    # No password option in the document's commands: it shows the prompt form, and names the other two in words.
    assert not any("password" in statement.command for statement in runnable_statements(text))
    for option in ("--password-file", "--password-env", "--state-password-file", "--transport-password-env"):
        assert option in text


def test_the_run_blocks_are_valid_shell():
    """The runner is not a shell; ``sh -n`` says whether a shell would at least parse what the document shows."""
    shell = shutil.which("sh")
    if shell is None:
        pytest.skip("no sh on this machine")
    blocks = [block for block in example.fenced_blocks(document()) if block.info[:2] == example.RUN_INFO]
    assert len(blocks) >= 20
    for block in blocks:
        done = subprocess.run([shell, "-n"], input="\n".join(block.lines) + "\n", capture_output=True, text=True, timeout=30)
        assert done.returncode == 0, f"block at line {block.first_line}: {done.stderr}"


@pytest.mark.parametrize(
    "line",
    [
        "medivote keys show keys/admin.key > out.txt",
        "medivote node run node1 &",
        "medivote keys show a.key; rm -rf keys",
        "rm -rf keys",
        "X=$(cat keys/admin.key)",
        "X=`medivote keys show keys/admin.key`",
        "sleep 5",
        "done",
    ],
)
def test_the_runner_refuses_a_line_it_does_not_understand(line):
    block = example.Block(("sh", "run"), 1, (line,), "x")
    with pytest.raises(example.WalkthroughError):
        example.parse_statements(block)


def test_the_runner_reads_the_forms_the_document_uses():
    block = example.Block(
        ("sh", "run"),
        10,
        (
            "# a comment",
            "for A in 1 2; do",
            "  for B in x y; do",
            "    medivote keys new --kind voter \\",
            "      --out keys/v$A$B.key",
            "  done",
            "done",
            "cat > f.json <<EOF",
            '{"a": "$A", "b": "${B}0"}',
            "EOF",
            "T=$(( (NOW + 5) * 1000 ))",
            "K=$(medivote keys show k | sed -n 's/^public key: //p')",
        ),
        "x",
    )
    outer, heredoc, arith, capture = example.parse_statements(block)
    assert (outer.kind, outer.name, outer.words) == ("for", "A", ("1", "2"))
    (inner,) = outer.body
    (command,) = inner.body
    assert (command.kind, command.line) == ("run", 13)
    assert command.command == "medivote keys new --kind voter --out keys/v$A$B.key"
    assert (heredoc.kind, heredoc.name, heredoc.words) == ("heredoc", "f.json", ('{"a": "$A", "b": "${B}0"}',))
    assert (arith.kind, arith.name, arith.command) == ("arith", "T", "(NOW + 5) * 1000")
    assert (capture.kind, capture.name, capture.pattern, capture.replacement) == ("capture", "K", "^public key: ", "")

    runner = example.Runner(pathlib.Path("."), "pw", {26611: 40001, 26621: 40002}, {"SETUP_SECONDS": "9"}, say=lambda line: None)
    runner.variables.update(NOW="100", A="1", B="x", K="ab26611cd")
    assert example._arithmetic(arith.command, runner.variables) == 105000
    assert runner.expand('{"a": "$A", "b": "${B}0"}') == '{"a": "1", "b": "x0"}'
    # Ports are replaced as whole numbers only, never inside a key.
    assert runner.expand("127.0.0.1:26611:$K") == "127.0.0.1:40001:ab26611cd"
    assert runner.expand("http://127.0.0.1:26621") == "http://127.0.0.1:40002"
    # Password options: one for each password the command asks for, none for a command that asks for none.
    env = example.PASSWORD_ENV
    assert runner.arguments("medivote keys show keys/admin.key") == ["keys", "show", "keys/admin.key"]
    assert runner.arguments("medivote keys new --kind voter --out v.key")[-2:] == ["--password-env", env]
    step = runner.arguments("medivote election decrypt --state-file s --state-password-file f")
    assert step[-4:] == ["--password-env", env, "--transport-password-env", env] and "--state-password-env" not in step
    with pytest.raises(example.WalkthroughError, match="before it sets it"):
        runner.expand("$MISSING")
    with pytest.raises(example.WalkthroughError):
        example.Runner(pathlib.Path("."), "pw", {}, {"OTHER": "1"})


# -- the run (slow) -----------------------------------------------------------------------------------


class Walk:
    """What one run of the example script left behind."""

    def __init__(self, work, record, stdout, stderr, returncode, seconds):
        self.work = work
        self.record = record
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode
        self.seconds = seconds
        self.records = record["records"]

    def of(self, group, command):
        return [entry for entry in self.records if entry["args"][:2] == [group, command]]


@pytest.fixture(scope="module")
def walked(tmp_path_factory):
    """Run ``examples/local_election.py`` once, as a person would, and read back what it did."""
    base = tmp_path_factory.mktemp("walkthrough")
    work = base / "election"
    work.mkdir()
    record_path = base / "record.json"
    env = {**os.environ, "PYTHONUNBUFFERED": "1", example.PASSWORD_ENV: PASSWORD}
    started = time.monotonic()
    with open(base / "stdout.txt", "w") as out, open(base / "stderr.txt", "w") as err:
        process = subprocess.Popen(
            [
                sys.executable, str(EXAMPLE), "--dir", str(work), "--record", str(record_path),
                "--setup-seconds", str(SETUP_SECONDS), "--voting-seconds", str(VOTING_SECONDS),
            ],  # fmt: skip
            stdin=subprocess.DEVNULL,
            stdout=out,
            stderr=err,
            cwd=str(base),
            env=env,
            start_new_session=True,  # the script and its nodes are one process group
        )
        _GROUPS.append(process.pid)
        try:
            try:
                returncode = process.wait(RUN_BOUND_SECONDS)
            except subprocess.TimeoutExpired:
                returncode = None
        finally:
            leftover = _kill_group(process.pid)  # whatever happened: nothing of the group stays
            process.wait(30)
    seconds = time.monotonic() - started
    stdout = (base / "stdout.txt").read_text()
    stderr = (base / "stderr.txt").read_text()
    assert returncode is not None, f"the walkthrough was still running after {RUN_BOUND_SECONDS} s:\n{stdout[-3000:]}\n{stderr[-3000:]}"
    assert returncode == 0, f"the walkthrough failed (exit status {returncode}):\n{stdout[-3000:]}\n{stderr[-3000:]}"
    assert not leftover, "the script ended but something of its process group was still running"
    return Walk(work, json.loads(record_path.read_text()), stdout, stderr, returncode, seconds)


def names_of(args):
    """The candidate names of a vote command's arguments (what is left when its options are taken out)."""
    takes_value = {"--node", "--genesis", "--election", "--voter-key-file", "--ranking-file", "--password-env"}
    names, i = [], 2
    while i < len(args):
        if args[i] in takes_value:
            i += 2
        elif args[i] == "--blank":
            i += 1
        else:
            names.append(args[i])
            i += 1
    return tuple(names)


def option(args, name):
    return args[args.index(name) + 1]


def names_of_expect(args):
    """The names after ``--expect``, up to the next option."""
    names = []
    for word in args[args.index("--expect") + 1 :]:
        if word.startswith("--"):
            break
        names.append(word)
    return tuple(names)


def cast_by_document(walk, election):
    """voter number -> the ranking the document's vote command gave, for one election."""
    eid = walk.record["variables"][ELECTION_VARIABLE[election]]
    cast = {}
    for entry in walk.of("election", "vote"):
        args = entry["args"]
        if option(args, "--election") != eid:
            continue
        voter = int(option(args, "--voter-key-file").removeprefix("keys/voter").removesuffix(".key"))
        assert voter not in cast
        if "--ranking-file" in args:
            assert names_of(args) == ()
            cast[voter] = tuple((walk.work / option(args, "--ranking-file")).read_text().split())
        else:
            cast[voter] = names_of(args)
            assert ("--blank" in args) == (cast[voter] == ())
        assert "the ballot is in block" in entry["stdout"]
    return cast


def audit_json(walk, election):
    """``medivote audit verify --json`` on the auditor's copy: a process of this test, with no node anywhere."""
    done = subprocess.run(
        [sys.executable, "-m", "medivote", "audit", "verify", "--json", "--genesis", "genesis.json", f"election{election}-record.json"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        cwd=str(walk.work / "auditor"),
        env={**os.environ, "PYTHONPATH": os.pathsep.join([str(REPO), *filter(None, [os.environ.get("PYTHONPATH")])])},
        timeout=120,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    return json.loads(done.stdout)


@pytest.mark.slow
def test_the_document_runs_from_an_empty_directory_to_two_verified_results(walked):
    walk = walked
    assert walk.seconds < RUN_BOUND_SECONDS
    assert walk.record["knobs"] == {"SETUP_SECONDS": str(SETUP_SECONDS), "VOTING_SECONDS": str(VOTING_SECONDS)}
    assert all(entry["returncode"] == 0 for entry in walk.records), [e["args"][:3] for e in walk.records if e["returncode"] != 0]
    assert "Traceback" not in walk.stdout + walk.stderr
    assert len(walk.of("keys", "new")) == 17 and len(walk.of("node", "init")) == 4

    for election in (1, 2):
        eid = walk.record["variables"][ELECTION_VARIABLE[election]]
        definition = json.loads((walk.work / f"election{election}.json").read_text())
        assert tuple(definition["candidates"]) == CANDIDATES and len(definition["trustees"]) == 3 and definition["threshold"] == 2
        assert (definition["ballot_mode"], definition["tally_rule"]) == (MODES[election], RULES[election])
        assert definition["closes_at_ms"] - definition["opens_at_ms"] == VOTING_SECONDS * 1000

        # The ballots the document cast are the ones this test chose ...
        assert cast_by_document(walk, election) == RANKINGS[election]
        rankings = [[CANDIDATES.index(name) for name in RANKINGS[election][voter]] for voter in sorted(RANKINGS[election])]

        # ... and the result the chain proved is the tally of exactly those, computed here.
        audit = audit_json(walk, election)
        assert (audit["verdict"], audit["outcome"], audit["election_id"]) == ("verified", "tallied", eid)
        assert all(check["passed"] and not check["skipped"] for check in audit["checks"]), [c for c in audit["checks"] if not c["passed"]]
        published = audit["published"]
        assert published == audit["recomputed"]
        seed = bytes.fromhex(published["tie_seed"])
        if election == 1:
            direct = tally(RULES[election], len(CANDIDATES), rankings=rankings, tie_seed=seed)
        else:
            direct = tally(RULES[election], len(CANDIDATES), pairwise=pairwise_matrix(rankings, len(CANDIDATES)), tie_seed=seed)
        assert published["tally"] == direct.to_obj()
        assert published["winner"] == direct.winner == CANDIDATES.index(WINNERS[election])
        assert published["pairwise"] == pairwise_matrix(rankings, len(CANDIDATES))
        assert (published["ballots"], published["counted"], published["spoiled"]) == (5, 5, 0)

        # What the document's own commands printed says the same.
        shown = [entry for entry in walk.of("election", "result") if option(entry["args"], "--election") == eid]
        plain, report = shown
        assert "--report" not in plain["args"] and "--report" in report["args"]
        assert f"winner:   {WINNERS[election]}\n" in plain["stdout"] and "ballots:  5 cast, 5 counted, 0 spoiled" in plain["stdout"]
        assert f"{WINNERS[election]} is elected." in report["stdout"]
        heading = "Do the head-to-head count and the instant runoff agree?"
        if election == 1:
            # The place the document points to: do the ranked-choice winner and the head-to-head winner differ?
            runoff = tally("irv", len(CANDIDATES), rankings=rankings, tie_seed=seed).winner
            matrix = pairwise_matrix(rankings, len(CANDIDATES))
            head_to_head = [a for a in range(4) if all(matrix[a][b] > matrix[b][a] for b in range(4) if b != a)]
            assert head_to_head == [runoff] == [0]
            assert (published["irv_winner"], published["condorcet_winner"], published["winners_differ"]) == (runoff, head_to_head[0], False)
            assert heading in report["stdout"] and "Yes, they are the same person." in report["stdout"]
            assert "Instant-runoff winner: Alice." in report["stdout"]
        else:
            assert "Instant-runoff winner" not in report["stdout"]  # nobody ever sees a ranking in this mode

        # Each trustee took its steps from its own state file; two decrypted.
        steps = [entry for entry in walk.of("election", "trustee-step") if option(entry["args"], "--election") == eid]
        assert len(steps) == 15
        published_steps = [entry["stdout"].splitlines()[0] for entry in steps if "transaction" in entry["stdout"]]
        assert len(published_steps) == 14  # 3 trustees x 4 ceremony steps, and 2 parts of the ring seed
        decrypts = [entry for entry in walk.of("election", "decrypt") if option(entry["args"], "--election") == eid]
        assert len(decrypts) == 2 and all("published decryption shares" in entry["stdout"] for entry in decrypts)
        assert len({option(entry["args"], "--state-file") for entry in decrypts}) == 2

        # The voters' own check.
        checks = [entry for entry in walk.of("election", "verify-vote") if option(entry["args"], "--election") == eid]
        assert len(checks) == {1: 2, 2: 1}[election]
        assert all("your ballot is on the chain" in entry["stdout"] for entry in checks)
        if election == 1:  # voter 3 also checked what the ballot opened to
            assert "--expect" in checks[1]["args"] and names_of_expect(checks[1]["args"]) == RANKINGS[1][3]

    # The audit the document ran was in the other "machine": a directory with three public files, no node.
    auditor = walk.work / "auditor"
    assert sorted(path.name for path in auditor.iterdir()) == ["election1-record.json", "election2-record.json", "genesis.json"]
    verifies = walk.of("audit", "verify")
    assert len(verifies) == 2
    for entry in verifies:
        assert entry["cwd"] == str(auditor.resolve()) and not any("127.0.0.1" in arg or "node" in arg for arg in entry["args"])
        assert entry["stdout"].startswith("verdict: verified\n") and "FAIL" not in entry["stdout"]
    # The second record was exported after every node had stopped.
    exports = walk.of("audit", "export")
    last_stop = max(i for i, entry in enumerate(walk.records) if entry["args"][:2] == ["node", "run"])
    assert walk.records.index(exports[1]) > last_stop


@pytest.mark.slow
def test_every_node_stops_on_sigterm_with_exit_status_0_and_starts_again_where_it_stopped(walked):
    exits = walked.record["node_exits"]
    assert len(exits) == 8  # four nodes, stopped after each part
    assert sorted(entry["args"][2] for entry in exits) == sorted(["node1", "node2", "node3", "node4"] * 2)
    for entry in exits:
        assert entry["returncode"] == 0, entry
        assert entry["seconds"] < STOP_BOUND_SECONDS, entry
    runs = walked.of("node", "run")
    assert len(runs) == 8 and all(entry["returncode"] == 0 for entry in runs)
    stopped_at = {}
    for entry in runs[:4]:
        lines = entry["stdout"].splitlines()
        assert "height: 0" in lines and lines[-1].startswith("stopped at height ")
        stopped_at[entry["args"][2]] = int(lines[-1].rsplit(" ", 1)[1])
    for entry in runs[4:]:
        lines = entry["stdout"].splitlines()
        # Started again, each node went on from the height its own first run stopped at.
        height = int(next(line for line in lines if line.startswith("height: ")).split()[1])
        assert height == stopped_at[entry["args"][2]] > 0
        assert lines[-1].startswith("stopped at height ") and int(lines[-1].rsplit(" ", 1)[1]) > height
        assert "Traceback" not in entry["stdout"] and "error" not in entry["stdout"].lower()


@pytest.mark.slow
def test_every_command_in_the_document_was_run(walked):
    """Fails if the document shows a ``medivote`` command that the run above did not run as a process."""
    ran = {}
    for entry in walked.records:
        ran.setdefault(entry["line"], entry)
    written = example.commands_in_document(document())
    assert len(written) > 60
    for line, command in written:
        assert line in ran, f"docs/QUICKSTART.md line {line} was not run: {command}"
        words = command[command.index("medivote ") :].split()
        assert ran[line]["args"][: len(words[1:3])] == words[1:3], (line, command)
    assert set(walked.record["lines_run"]) == set(ran) == {line for line, _ in written}


@pytest.mark.slow
def test_the_script_shows_each_command_before_its_output(walked):
    out = walked.stdout
    assert f"Running the commands of {DOCUMENT}" in out
    shown = [line[2:] for line in out.splitlines() if line.startswith("$ ")]
    commands = [line for line in shown if line.startswith("medivote ")]
    # Every process that was run was shown (the polls of a waiting loop are shown once, as the loop).
    polls = sum(1 for entry in walked.records if entry["args"][:2] == ["election", "status"]) - sum(
        1 for line in commands if line.startswith("medivote election status ")
    )
    assert len(commands) + polls == len(walked.records) and polls > 4
    assert sum(1 for line in shown if line.startswith("until medivote election status ")) == 4
    position = out.index("$ medivote genesis init ")
    assert position < out.index("genesis hash: ") < out.index("$ medivote genesis show ")
    assert "$ kill -TERM <the 4 node processes>" in out and out.count("exit status 0 after") == 8
    assert "How long each part took:" in out and out.rstrip().endswith("every node stopped with exit status 0.")
    assert walked.stderr == ""


@pytest.mark.slow
def test_no_secret_is_in_any_output_argument_or_readable_file(walked):
    walk = walked
    key_files = sorted((walk.work / "keys").iterdir()) + [walk.work / f"node{n}" / "keys" / "validator.json" for n in (1, 2, 3, 4)]
    state_files = sorted(walk.work.glob("trustee*/election*.state"))
    assert len(key_files) == 21 and len(state_files) == 6
    secrets = {PASSWORD}
    for path in key_files + state_files:
        kind, secret = keystore.decrypt_key(keystore.load_keyfile(path), PASSWORD)
        if path in state_files:
            # A state file holds JSON.  Its long hex strings pack several values together (the secret
            # numbers of the ceremony among them), so every run of 32 bytes inside one is looked for.
            for value in _hex_strings(json.loads(secret)):
                secrets.update(value[i : i + 64] for i in range(0, len(value) - 63, 2))
        else:
            secrets.add(secret.hex())
        assert stat.S_IMODE(path.stat().st_mode) == 0o600, path
    assert len(secrets) > 1 + 17 + 6 * 100
    public = (walk.work / "auditor" / "election1-record.json").read_text() + (walk.work / "auditor" / "election2-record.json").read_text()
    public += "".join(path.read_text() for path in sorted(walk.work.glob("roll*/voter*.json")))
    secrets = {value for value in secrets if value not in public}  # what is on the chain anyway is no secret
    assert PASSWORD in secrets and len(secrets) > 1 + 17 + 6 * 100

    spoken = walk.stdout + walk.stderr + json.dumps(walk.record)
    for value in secrets:
        assert value not in spoken, "a secret is in an output, an argument or the run's record"
    assert example.PASSWORD_ENV in spoken  # the variable's name is, its value is not

    protected = {path.resolve() for path in key_files + state_files}
    for path in walk.work.rglob("*"):
        if not path.is_file() or path.resolve() in protected:
            continue
        content = path.read_bytes()
        for value in secrets:
            assert value.encode() not in content, f"{path} holds a secret in the clear"
            if value != PASSWORD:
                assert bytes.fromhex(value) not in content, f"{path} holds a secret in the clear"
    for n in (1, 2, 3, 4):
        assert stat.S_IMODE((walk.work / f"node{n}").stat().st_mode) == 0o700
        assert stat.S_IMODE((walk.work / f"node{n}" / "keys").stat().st_mode) == 0o700


def _hex_strings(value):
    if isinstance(value, str):
        if value and all(ch in "0123456789abcdef" for ch in value):
            yield value
    elif isinstance(value, dict):
        for inner in value.values():
            yield from _hex_strings(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from _hex_strings(inner)
