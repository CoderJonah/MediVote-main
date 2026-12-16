"""``medivote election ...``: a whole election through the commands, and what every command promises.

The tables of ``test_cli_contract.py`` and ``test_cli_main.py`` do not know
this group.  This file holds the same promises for each of its commands:
help that says what it does, writes and refuses; ``--json`` with exactly
the documented keys; passwords only from a file or a named environment
variable; a failing invocation that exits non-zero with one plain line and
no secret.
"""
import contextlib
import io
import json
import os
import stat
import socket
import time

import pytest

from medivote.cli import build_parser, common, main
from medivote.crypto import keystore
from medivote.crypto.group import scalar_to_bytes
from medivote.crypto.keystore import MIN_SCRYPT_N
from medivote.election import actors, queries
from medivote.tally import tally
from medivote.tally.report import explain

from .test_cli_main import cli_environment, no_secret_in, no_terminal, prompts  # noqa: F401  (fixtures)
from .test_client_http import LOOPBACK, Net, key, scalar, small_config
from .test_election_actors import wait_time

GROUP = "election"
COMMANDS = {
    "create", "status", "trustee-step", "registration", "roll-add", "roll-seal",
    "vote", "verify-vote", "decrypt", "result",
}  # fmt: skip
KEY_PASSWORD = "the key files' password 1"
STATE_PASSWORD = "the state files' password 2"
VOTES = (("Cy", "Ada", "Bo", "Di"), ("Cy", "Bo", "Ada", "Di"), ("Ada", "Cy", "Di", "Bo"))
STEP_KEYS = {"action", "detail", "done", "election_id", "height", "role", "sent", "tx_id", "waiting"}


def call(*argv):
    """``main(argv)`` in this process: ``(exit status, standard output, standard error)``."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main([os.fspath(item) for item in argv])
    return code, out.getvalue(), err.getvalue()


def good(*argv):
    code, out, err = call(*argv)
    assert code == 0, (argv[:2], code, out, err)
    return out


def good_json(*argv):
    text = good(*argv, "--json")
    obj = json.loads(text)
    assert text == json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    return obj


def bad(*argv, code=1, match=None):
    """A command that must fail: the exit status, and one plain line on standard error."""
    got, out, err = call(*argv)
    assert got == code, (argv[:2], got, out, err)
    lines = [line for line in err.splitlines() if not line.startswith("medivote: warning: ")]
    assert len(lines) == 1 and lines[0].startswith("medivote: error: ") and "Traceback" not in err, err
    if match is not None:
        assert match in lines[0], err
    return out, err


def children(parser):
    found = {}
    for action in parser._actions:
        if isinstance(action.choices, dict):
            found.update(action.choices)
    return found


def parsers():
    return children(children(build_parser())[GROUP])


def key_file(path, secret, kind):
    obj = keystore.encrypt_key(secret, KEY_PASSWORD, kind=kind, public=common.public_of(kind, secret), scrypt_n=MIN_SCRYPT_N)
    keystore.save_keyfile(path, obj)
    return path


class Site:
    """One node, the key files of everyone in one election, and what each command printed while it ran."""

    def __init__(self, root):
        self.root = root
        self.net = Net(root, n=1, label="cli").start(0)
        self.config = small_config(self.net, label="cli", trustees=2, threshold=2)
        self.eid = self.config.election_id.hex()
        self.config_path = root / "election.json"
        self.config_path.write_text(json.dumps(self.config.to_obj(), indent=2))
        self.key_password = root / "key-password.txt"
        self.state_password = root / "state-password.txt"
        for path, password in ((self.key_password, KEY_PASSWORD), (self.state_password, STATE_PASSWORD)):
            path.write_text(password + "\n")
            path.chmod(0o600)
        self.admin = key_file(root / "admin.json", self.net.admin.seed, "admin")
        self.registrar = key_file(root / "registrar.json", key("cli-registrar").seed, "registrar")
        self.sign = {i: key_file(root / f"sign-{i}.json", key(f"cli-trustee-{i}").seed, "trustee-sign") for i in (1, 2)}
        self.transport = {
            i: key_file(root / f"transport-{i}.json", scalar_to_bytes(scalar(f"cli-transport-{i}")), "trustee-transport")
            for i in (1, 2)
        }
        self.voters = [key_file(root / f"voter-{i}.json", scalar_to_bytes(scalar(f"cli-voter-{i}")), "voter") for i in range(4)]
        self.secrets = [KEY_PASSWORD, STATE_PASSWORD, self.net.admin.seed, key("cli-registrar").seed]
        self.secrets += [key(f"cli-trustee-{i}").seed for i in (1, 2)]
        self.secrets += [scalar_to_bytes(scalar(f"cli-transport-{i}")) for i in (1, 2)]
        self.secrets += [scalar_to_bytes(scalar(f"cli-voter-{i}")) for i in range(4)]
        self.seen = {}  # command -> the JSON objects it printed
        self.text = []  # everything any command printed

    def node(self):
        return ("--node", self.net.url(0), "--genesis", self.net.genesis_path)

    def at(self, eid=None):
        return (*self.node(), "--election", eid or self.eid)

    def password(self):
        return ("--password-file", self.key_password)

    def trustee(self, i):
        return (
            *self.at(), "--key-file", self.sign[i], "--transport-key-file", self.transport[i], "--state-file", self.root / f"state-{i}.json",
            *self.password(), "--transport-password-file", self.key_password, "--state-password-file", self.state_password,
        )  # fmt: skip

    def voter(self, i):
        return (*self.at(), "--voter-key-file", self.voters[i], *self.password())

    def do(self, command, *argv):
        code, out, err = call(GROUP, command, *argv, "--json")
        assert code == 0, (command, code, out, err)
        self.text.append(out + err)
        obj = json.loads(out)
        assert out == json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
        self.seen.setdefault(command, []).append(obj)
        return obj

    def status(self):
        return self.do("status", *self.at())

    def trustees_until(self, done, rounds=10):
        for _ in range(rounds):
            for i in (1, 2):
                while self.do("trustee-step", *self.trustee(i))["sent"]:
                    pass
            if done(self.status()):
                return
        raise AssertionError("the trustees did not get there")

    def run(self):
        create = (*self.node(), "--config", self.config_path, "--key-file", self.admin, *self.password())
        first = self.do("create", *create)
        assert first["sent"] and first["election_id"] == self.eid and first["action"] == "election_create"
        assert not self.do("create", *create)["sent"]
        assert self.status()["status"] == "setup"
        planned = self.do("trustee-step", *self.trustee(1), "--dry-run")
        assert planned["action"] == "dkg_precommit" and not planned["sent"] and not (self.root / "state-1.json").exists()
        self.trustees_until(lambda status: status["ceremony_complete"])

        entries = []
        for i in range(3):
            entries.append(self.root / f"entry-{i}.json")
            made = self.do("registration", "--election", self.eid, "--voter-key-file", self.voters[i], "--out", entries[i], *self.password())
            assert made["out"] == str(entries[i]) and len(made["public"]) == 66
        registrar = (*self.at(), "--key-file", self.registrar, *self.password())
        assert self.do("roll-add", *registrar, *entries[:2])["sent"]
        assert self.do("roll-add", *registrar, *entries)["sent"]
        assert not self.do("roll-add", *registrar, *entries)["sent"]
        assert self.do("roll-seal", *registrar, "--count", "3")["sent"]
        assert not self.do("roll-seal", *registrar)["sent"]
        self.trustees_until(lambda status: status["rings"] > 0)
        assert self.status()["status"] == "ready"

        wait_time(self.net, self.config.opens_at_ms)
        assert self.status()["status"] == "open"
        for i in range(3):
            how = VOTES[i]
            if i == 2:  # this one from a file
                ranking = self.root / "ranking.txt"
                ranking.write_text("\n".join(how) + "\n")
                how = ("--ranking-file", ranking)
            cast = self.do("vote", *self.voter(i), *how)
            assert cast["sent"] and cast["action"] == "ballot_cast"
        assert not self.do("vote", *self.voter(0), *VOTES[1])["sent"]
        early = self.do("verify-vote", *self.voter(0))
        assert early["on_chain"] and not early["result_published"] and early["included_in_result"] is None
        assert self.do("decrypt", *self.trustee(1))["waiting"]

        wait_time(self.net, self.config.closes_at_ms)
        deadline = time.monotonic() + 30
        while self.status()["status"] != "closed":
            assert time.monotonic() < deadline
            time.sleep(0.02)
        for i in (1, 2):
            assert self.do("decrypt", *self.trustee(i))["sent"]
        while self.status()["status"] != "tallied":
            assert time.monotonic() < deadline
            time.sleep(0.02)
        assert self.do("decrypt", *self.trustee(1))["done"]
        self.result = self.do("result", *self.at())
        self.report = self.do("result", *self.at(), "--report")
        self.verified = self.do("verify-vote", *self.voter(1), "--expect", *VOTES[1])
        return self


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    patch = pytest.MonkeyPatch()
    patch.setattr(common, "SCRYPT_N", MIN_SCRYPT_N)
    site = Site(tmp_path_factory.mktemp("cli-election"))
    try:
        yield site.run()
        assert site.net.failures() == {}
    finally:
        site.net.close()
        patch.undo()


# -- the whole election ------------------------------------------------------------------


def test_the_commands_run_a_whole_election_and_the_result_is_the_direct_tally(site):
    result = site.result
    assert result["status"] == "tallied" and result["winner"] == "Cy" and result["explanation"] is None
    assert result["candidates"] == ["Ada", "Bo", "Cy", "Di"]
    rankings = [[result["candidates"].index(name) for name in vote] for vote in VOTES]
    direct = tally("condorcet_irv", 4, rankings=rankings, tie_seed=bytes.fromhex(result["result"]["tie_seed"]))
    assert result["result"]["tally"] == direct.to_obj()
    assert result["result"]["ballots"] == 3 and result["result"]["spoiled"] == 0

    # The report is the one medivote.tally.report writes for the same tally.
    explained = explain(direct, result["candidates"])
    assert site.report["explanation"] == explained.to_obj()
    text = good(GROUP, "result", *site.at(), "--report")
    assert text == explained.to_text()
    plain = good(GROUP, "result", *site.at())
    assert "winner:   Cy" in plain and "3 cast, 3 counted, 0 spoiled" in plain

    assert site.verified["on_chain"] and site.verified["included_in_result"] and site.verified["matches"] is True
    assert site.verified["ballots_in_result"] == 3 and site.verified["spoiled"] is False
    words = good(GROUP, "verify-vote", *site.voter(2))
    assert "your ballot is on the chain" in words and "yours among them" in words


def test_every_command_of_the_group_is_here_and_was_run(site):
    assert set(parsers()) == COMMANDS
    assert set(site.seen) == COMMANDS


@pytest.mark.parametrize("name", sorted(COMMANDS))
def test_help_says_what_a_command_does_writes_and_refuses(name):
    code, out, err = call(GROUP, name, "--help")
    assert code == 0 and err == ""
    text = " ".join(out.split())
    assert "Writes: " in text and "Refuses: " in text and "Exit status: 0 success" in text
    assert f"usage: medivote {GROUP} {name}" in text
    if name in ("create", "trustee-step", "roll-add", "roll-seal", "vote", "decrypt"):
        assert "transaction" in text  # what it writes to the chain is said too


@pytest.mark.parametrize("name", sorted(COMMANDS))
def test_help_cuts_no_name_in_two_at_a_hyphen_whatever_the_width_of_the_terminal(name, monkeypatch):
    """An option's help is wrapped at hyphens: "(kind trustee-" / "transport)" was what 80 columns showed."""
    for columns in (60, 72, 80, 100, 132):
        monkeypatch.setenv("COLUMNS", str(columns))
        code, out, err = call(GROUP, name, "--help")
        assert code == 0 and err == ""
        assert not any(line.endswith("-") for line in out.splitlines()), (columns, out)
    if name in ("trustee-step", "decrypt"):  # the two key kinds a trustee has to type, each whole
        assert "kind trustee-sign: " in out and "kind trustee-transport: " in out


def test_help_names_the_lock_that_a_trustee_command_leaves_beside_its_state_file(site, tmp_path):
    """The trustee's lock is a file too: empty, mode 0600, made beside --state-file and never removed."""
    beside = sorted(path.name for path in site.root.iterdir() if path.name.startswith("state-1.json"))
    assert beside == ["state-1.json", "state-1.json.lock"]
    lock = site.root / "state-1.json.lock"
    assert lock.read_bytes() == b"" and stat.S_IMODE(os.stat(lock).st_mode) == 0o600

    # Nothing is owed to a tallied election: a dry run leaves nothing at all, a step leaves the lock alone.
    home = tmp_path / "trustee"
    home.mkdir()
    fresh = list(site.trustee(1))
    fresh[fresh.index("--state-file") + 1] = home / "state.json"
    assert not good_json(GROUP, "trustee-step", *fresh, "--dry-run")["sent"] and os.listdir(home) == []
    assert not good_json(GROUP, "trustee-step", *fresh)["sent"] and os.listdir(home) == ["state.json.lock"]
    assert (home / "state.json.lock").read_bytes() == b""
    # ... and so does a step that fails: the lock is taken before the node is asked anything.
    away = home / "away"
    away.mkdir()
    fresh[fresh.index("--state-file") + 1] = away / "state.json"
    fresh[fresh.index("--node") + 1] = "http://127.0.0.1:1"
    bad(GROUP, "trustee-step", *fresh)
    assert os.listdir(away) == ["state.json.lock"]
    bad(GROUP, "decrypt", *fresh)  # this one asks the node first, and takes the lock only for a closed election
    assert os.listdir(away) == ["state.json.lock"]

    for name in ("trustee-step", "decrypt"):
        code, out, err = call(GROUP, name, "--help")
        assert code == 0 and err == ""
        writes = " ".join(out.split()).split("Writes: ")[1].split("Refuses: ")[0]
        assert "its lock, the empty file named like the state file with .lock added" in writes, writes


def test_json_output_has_exactly_the_documented_keys_for_every_command(site):
    for name, parser in parsers().items():
        documented = parser.get_default("json_keys")
        assert documented is not None, name  # every command of this group has --json
        code, out, _ = call(GROUP, name, "--help")
        for documented_key in documented:
            assert f"  {documented_key}: " in out, (name, documented_key)
        assert site.seen[name], name
        for obj in site.seen[name]:
            assert set(obj) == set(documented), name
    for name in ("create", "trustee-step", "roll-add", "roll-seal", "vote", "decrypt"):
        assert set(parsers()[name].get_default("json_keys")) == STEP_KEYS
    assert set(site.seen["create"][0]) == set(actors.Step("r", "a", "d").to_obj()) | {"election_id"}


def test_every_password_option_is_a_file_or_a_named_variable(site):
    seen = {}
    for name, parser in parsers().items():
        flags = {flag: action for action in parser._actions for flag in action.option_strings}
        assert "--password" not in flags and "--state-password" not in flags
        for flag, action in flags.items():
            if "password" not in flag and "passphrase" not in flag:
                continue
            seen[name] = seen.get(name, 0) + 1
            assert flag.endswith("password-file") or flag.endswith("password-env"), (name, flag)
            assert action.nargs is None and action.default is None and action.required is False
            text = " ".join(action.help.split())
            if flag.endswith("-file"):
                assert flag[: -len("-file")] + "-env" in flags
                assert "first line of FILE" in text and "never taken from an argument" in text
            else:
                assert flag[: -len("-env")] + "-file" in flags
                assert "environment variable named VAR" in text and "tests and automation only" in text
    # One key file, one password; a trustee has two key files and its state file.
    assert seen == {
        "create": 2, "registration": 2, "roll-add": 2, "roll-seal": 2, "vote": 2, "verify-vote": 2,
        "trustee-step": 6, "decrypt": 6,
    }  # fmt: skip
    # A password given as a value is a usage error, and is not repeated... because there is no such option.
    bad(GROUP, "roll-seal", *site.at(), "--key-file", site.registrar, "--password", KEY_PASSWORD, code=2)
    # Options cannot be abbreviated either.
    bad(GROUP, "roll-seal", *site.at(), "--key-file", site.registrar, "--password-fil", site.key_password, code=2)


def test_a_secret_typed_where_a_file_name_belongs_is_not_repeated_and_no_password_is_asked_first(site, prompts):  # noqa: F811
    names = {flag for parser in parsers().values() for action in parser._actions for flag in action.option_strings}
    assert not names & {"--password", "--passphrase", "--key", "--secret", "--share", "--seed-hex", "--voter-key", "--transport-key", "--state"}
    for flag in names:
        if "key" in flag or "state" in flag or "password" in flag:
            assert flag.endswith("-file") or flag.endswith("-env"), flag
    typed = "hunter2-typed-in-the-wrong-place"
    trustee = [*site.at(), "--state-file", site.root / "state-1.json"]
    for command, argv, option in (
        ("create", [*site.node(), "--config", site.config_path, "--key-file", typed], "--key-file"),
        ("roll-add", [*site.at(), "--key-file", typed, site.root / "entry-0.json"], "--key-file"),
        ("roll-seal", [*site.at(), "--key-file", typed], "--key-file"),
        ("registration", ["--election", site.eid, "--out", site.root / "never.json", "--voter-key-file", typed], "--voter-key-file"),
        ("vote", [*site.at(), "--voter-key-file", typed, "Cy"], "--voter-key-file"),
        ("verify-vote", [*site.at(), "--voter-key-file", typed], "--voter-key-file"),
        ("trustee-step", [*trustee, "--key-file", typed, "--transport-key-file", site.transport[1]], "--key-file"),
        ("decrypt", [*trustee, "--key-file", site.sign[1], "--transport-key-file", typed], "--transport-key-file"),
    ):
        out, err = bad(GROUP, command, *argv, match=f"key file named by {option}")
        assert typed not in out + err, command
    out, err = bad(GROUP, "roll-seal", *site.at(), "--key-file", site.registrar, "--password-file", typed, match="named by --password-file")
    assert typed not in out + err
    assert prompts.asked == [] and not (site.root / "never.json").exists()


def test_a_ranking_that_cannot_be_cast_fails_before_any_password_is_asked_for(site, prompts):  # noqa: F811
    argv = [*site.at(), "--voter-key-file", site.voters[3]]  # no password option: a prompt would be next
    bad(GROUP, "vote", *argv, "Cy", "Eve", match="not a candidate")
    bad(GROUP, "vote", *argv, "Cy", "Cy", match="twice")
    bad(GROUP, "verify-vote", *argv, "--expect", "Nobody", match="not a candidate")
    assert prompts.asked == []


def test_a_password_can_come_from_a_named_environment_variable(site, monkeypatch):
    monkeypatch.setenv("MEDIVOTE_TEST_ELECTION_PASSWORD", KEY_PASSWORD)
    out = good(GROUP, "verify-vote", *site.at(), "--voter-key-file", site.voters[0], "--password-env", "MEDIVOTE_TEST_ELECTION_PASSWORD")
    assert "your ballot is on the chain" in out
    monkeypatch.setenv("MEDIVOTE_TEST_ELECTION_PASSWORD", "not it")
    _, err = bad(GROUP, "verify-vote", *site.at(), "--voter-key-file", site.voters[0], "--password-env", "MEDIVOTE_TEST_ELECTION_PASSWORD")
    assert "not it" not in err


def test_nothing_any_command_printed_holds_a_secret_or_a_ranking(site):
    everything = "".join(site.text)
    no_secret_in(everything, *site.secrets)
    for state in (1, 2):
        path = site.root / f"state-{state}.json"
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        kind, plain = keystore.decrypt_key(keystore.load_keyfile(path), STATE_PASSWORD)
        assert kind == actors.TRUSTEE_STATE_KIND
        record = json.loads(plain)
        no_secret_in(everything + path.read_text(), record["session"], record["session"][:64])
    for objects in (site.seen["vote"], site.seen["verify-vote"]):
        for obj in objects:
            assert not any(name in json.dumps(obj) for name in ("Ada", "Bo", "Cy", "Di"))
    code, out, err = call(GROUP, "vote", *site.voter(1), *VOTES[1])  # the text form as well
    assert code == 0 and not any(name in out + err for name in ("Ada", "Cy", "Di"))


# -- one failing invocation for every command --------------------------------------------


def failing(site, tmp_path):
    """``{command: (argv, part of the error, exit status)}``: each fails without changing anything."""
    other = small_config(site.net, label="cli-other", trustees=2, threshold=2)
    other_path = tmp_path / "other.json"
    other_path.write_text(json.dumps(other.to_obj()))
    wrong_password = tmp_path / "wrong.txt"
    wrong_password.write_text("this is not the password\n")
    wrong_password.chmod(0o600)
    foreign_entry = tmp_path / "foreign-entry.json"
    code, _, _ = call(GROUP, "registration", "--election", other.election_id.hex(), "--voter-key-file", site.voters[3],
                      "--out", foreign_entry, *site.password())  # fmt: skip
    assert code == 0
    mixed = list(site.trustee(1))
    mixed[mixed.index("--transport-key-file") + 1] = site.transport[2]
    wrong_key = list(site.trustee(2))
    wrong_key[wrong_key.index("--password-file") + 1] = wrong_password
    return {
        "create": ((*site.node(), "--config", other_path, "--key-file", site.registrar, *site.password()), "kind 'registrar'", 1),
        "status": (site.at("ab" * 32), "no such election", 1),
        "trustee-step": (tuple(mixed), "transport key", 1),
        "registration": (("--election", site.eid, "--voter-key-file", site.voters[0], "--out", site.root / "entry-0.json", *site.password()), "", 1),
        "roll-add": ((*site.at(), "--key-file", site.registrar, *site.password(), foreign_entry), "proof of possession", 1),
        "roll-seal": ((*site.at(), "--key-file", site.registrar, "--password-file", wrong_password), "registrar.json", 1),
        "vote": ((*site.voter(3), "Cy", "Eve"), "not a candidate", 1),
        "verify-vote": (site.voter(3), "no ballot of this key", 1),
        "decrypt": (tuple(wrong_key), "sign-2.json", 1),
        "result": (site.at(other.election_id.hex()), "no such election", 1),
    }


@pytest.mark.parametrize("name", sorted(COMMANDS))
def test_a_failure_is_a_non_zero_exit_one_plain_line_and_no_secret(site, tmp_path, name):
    table = failing(site, tmp_path)
    assert set(table) == COMMANDS
    argv, match, code = table[name]
    before = site.net.client().status().height
    out, err = bad(GROUP, name, *argv, code=code, match=match)
    no_secret_in(out + err, *site.secrets, "this is not the password")
    assert "Eve" not in out + err  # what was typed as a ranking is not repeated
    if name != "verify-vote":
        assert out == ""
    meta = queries.get_meta(site.net.client().verified_view(), bytes.fromhex(site.eid))
    assert meta["status"] == "tallied" and meta["ballots"] == 3 and site.net.client().status().height >= before


def test_usage_errors_and_a_node_that_is_not_there(site, tmp_path):
    bad(GROUP, "status", "--node", "https://127.0.0.1:1", "--genesis", site.net.genesis_path, "--election", site.eid, code=2, match="--node")
    bad(GROUP, "status", *site.node(), "--election", "xyz", code=2, match="64 lower-case hex digits")
    bad(GROUP, "status", "--node", site.net.url(0), "--election", site.eid, code=2)  # no genesis document: nothing could be checked
    bad(GROUP, "status", "--node", site.net.url(0), "--genesis", site.config_path, "--election", site.eid, match="not a genesis document")
    with socket.socket() as probe:
        probe.bind((LOOPBACK, 0))
        port = probe.getsockname()[1]
    bad(GROUP, "status", "--node", f"http://{LOOPBACK}:{port}", "--genesis", site.net.genesis_path, "--election", site.eid)
    bad(GROUP, "vote", *site.voter(3), "Cy", "--ranking-file", tmp_path / "none.txt", code=2, match="not both")
    bad(GROUP, "vote", *site.voter(3), code=2, match="--blank")  # no names: never a blank ballot by mistake
    bad(GROUP, "vote", *site.voter(3), "--blank", "Cy", code=2, match="--blank")
    empty = tmp_path / "empty.txt"
    empty.write_text("\n")
    bad(GROUP, "vote", *site.voter(3), "--ranking-file", empty, code=2, match="--blank")
    bad(GROUP, "vote", *site.voter(3), "--ranking-file", tmp_path / "none.txt", match="ranking file")
    bad(GROUP, "roll-seal", *site.at(), "--key-file", site.registrar, *site.password(), "--count", "-1", code=2)
    floats = tmp_path / "floats.json"
    floats.write_text('{"threshold": 1.5}')
    bad(GROUP, "create", *site.node(), "--config", floats, "--key-file", site.admin, *site.password(), match="not JSON this command accepts")
    twice = tmp_path / "twice.json"
    twice.write_text('{"title": "a", "title": "b"}')
    bad(GROUP, "create", *site.node(), "--config", twice, "--key-file", site.admin, *site.password(), match="not JSON this command accepts")
    shape = tmp_path / "shape.json"
    shape.write_text('{"title": "a"}')
    bad(GROUP, "create", *site.node(), "--config", shape, "--key-file", site.admin, *site.password(), match="not an election definition")
    bad(GROUP, "verify-vote", *site.voter(1), "--expect", *VOTES[0], match="another ranking")


def test_an_election_without_a_result_says_so_and_a_trustee_needs_its_own_state_file(site, tmp_path):
    fresh = small_config(site.net, label="cli", trustees=2, threshold=2, opens_in=3_700_000)  # the same people again
    assert fresh.election_id.hex() != site.eid
    path = tmp_path / "fresh.json"
    path.write_text(json.dumps(fresh.to_obj()))
    created = good_json(GROUP, "create", *site.node(), "--config", path, "--key-file", site.admin, *site.password())
    assert created["sent"] and created["election_id"] == fresh.election_id.hex()
    bad(GROUP, "result", *site.at(fresh.election_id.hex()), match="no result yet")
    status = good_json(GROUP, "status", *site.at(fresh.election_id.hex()))
    assert status["status"] == "setup" and status["failure"] is None and status["ballots"] == 0

    # A trustee's first step in it: the state file of the other election is not this one's, a wrong
    # password opens nothing, and neither failure publishes anything or says what the file holds.
    def trustee(state, state_password=site.state_password):
        argv = list(site.trustee(1))
        argv[argv.index("--election") + 1] = fresh.election_id.hex()
        argv[argv.index("--state-file") + 1] = state
        argv[argv.index("--state-password-file") + 1] = state_password
        return argv

    wrong = tmp_path / "wrong.txt"
    wrong.write_text("this is not the password\n")
    wrong.chmod(0o600)
    _, err = bad(GROUP, "trustee-step", *trustee(site.root / "state-1.json"), match="another election")
    no_secret_in(err, *site.secrets)
    first = good_json(GROUP, "trustee-step", *trustee(tmp_path / "state.json"))
    assert first["sent"] and first["action"] == "dkg_precommit" and first["role"] == "trustee"
    assert stat.S_IMODE(os.stat(tmp_path / "state.json").st_mode) == 0o600
    _, err = bad(GROUP, "trustee-step", *trustee(tmp_path / "state.json", wrong), match="trustee state file")
    no_secret_in(err, *site.secrets, "this is not the password")
    _, err = bad(GROUP, "trustee-step", *trustee(tmp_path / "lost.json"), match="state file is missing")
    assert not (tmp_path / "lost.json").exists()
    again = good_json(GROUP, "trustee-step", *trustee(tmp_path / "state.json"))
    assert again["waiting"] and not again["sent"]
