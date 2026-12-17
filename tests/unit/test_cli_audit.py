"""``medivote audit export`` and ``medivote audit verify``, and the command-line contract for both.

The lead's tables (``test_cli_contract.py``) do not know this group, so this
file checks for both commands what those tables check for the others: help
that says what the command does, writes and refuses; ``--json`` with exactly
the documented keys; no password option of any kind; and for each command a
failing invocation that exits non-zero with one plain line and no secret.
"""
import hashlib
import json
import os

import pytest

from medivote.audit import ChainTranscript
from medivote.cli import build_parser
from medivote.election import queries

from .test_audit_support import PAIRWISE, RANKED, RANKINGS, StoredWorld, fresh, played, reseal, resign, transactions, tx_at
from .test_cli_main import cli_environment, fails, no_secret_in, no_terminal, ok, ok_json, run  # noqa: F401  (fixtures)

GROUP = "audit"
NAMES = ("export", "verify")
EXPORT_KEYS = {"blocks", "bytes", "election_id", "finished", "out"}
VERIFY_KEYS = {
    "checks",
    "election_id",
    "failure_reason",
    "finished_height",
    "height",
    "outcome",
    "published",
    "recomputed",
    "verdict",
    "genesis_hash", "scope",  # round 6: which genesis document, and what a failed election's verdict covers
}


def children(parser):
    found = {}
    for action in parser._actions:
        if isinstance(action.choices, dict):
            found.update(action.choices)
    return found


def command(name):
    return children(children(build_parser())[GROUP])[name]


def json_object(text):
    obj = json.loads(text)
    assert isinstance(obj, dict) and text.isascii() and text.endswith("}\n")
    assert text == json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    return obj


def tree(directory):
    """``{name: (size, sha256)}`` of every file under ``directory``."""
    found = {}
    for root, _, names in os.walk(directory):
        for name in names:
            path = os.path.join(root, name)
            with open(path, "rb") as handle:
                data = handle.read()
            found[os.path.relpath(path, directory)] = (len(data), hashlib.sha256(data).hexdigest())
    return found


def secrets_of(world):
    return [world.validator.seed, world.admin.seed, world.registrar.seed, *(key.seed for key in world.trustee_keys)]


class Site:
    """A block store, a genesis file and an exported transcript on disk."""

    def __init__(self, tmp_path, world, obj=None):
        self.world = world
        self.dir = tmp_path
        self.store = str(world.write_store(str(tmp_path / "blocks")))
        self.genesis = str(tmp_path / "genesis.json")
        world.genesis.save(self.genesis)
        self.election = world.eid.hex()
        self.transcript = str(tmp_path / "transcript.json")
        if obj is not None:
            self.write(obj)

    def write(self, obj, name="transcript.json"):
        path = str(self.dir / name)
        with open(path, "wb") as handle:
            handle.write(ChainTranscript.from_obj(obj).encode())
        return path

    def export_args(self, out=None, **changed):
        values = {"store": self.store, "genesis": self.genesis, "election": self.election, "out": out or self.transcript}
        values.update(changed)
        return ["audit", "export", *(part for key, value in values.items() for part in (f"--{key}", value))]


@pytest.fixture
def site(tmp_path):
    world, obj = played(RANKED)
    return Site(tmp_path, world, obj)


# -- the contract: help, json keys, no passwords ------------------------------------------


def test_the_audit_group_has_exactly_its_two_commands():
    assert set(children(children(build_parser())[GROUP])) == set(NAMES)


@pytest.mark.parametrize("name", NAMES)
def test_help_says_what_the_command_does_what_it_writes_and_what_it_refuses(capsys, name):
    text = ok(capsys, GROUP, name, "--help")
    assert text.startswith(f"usage: medivote {GROUP} {name} ")
    _, _, rest = text.partition("\n\n")
    does, _, rest = rest.partition("\n\nWrites: ")
    writes, _, rest = rest.partition("\n\nRefuses: ")
    refuses, _, rest = rest.partition("\n\n")
    assert len(does.split()) >= 8, text
    assert writes.strip() and refuses.strip(), text
    assert "Exit status: 0 success, 1 " in text
    assert not any(line.endswith("-") for line in text.splitlines()), text


@pytest.mark.parametrize("name, keys", [("export", EXPORT_KEYS), ("verify", VERIFY_KEYS)])
def test_both_commands_have_json_and_document_exactly_their_keys(capsys, name, keys):
    parser = command(name)
    assert set(parser.get_default("json_keys")) == keys
    text = ok(capsys, GROUP, name, "--help")
    assert "--json" in text
    for key in keys:
        assert f"\n  {key}: " in text, (name, key)


@pytest.mark.parametrize("name", NAMES)
def test_neither_command_takes_a_password_a_key_or_any_other_secret(name):
    flags = {flag for action in command(name)._actions for flag in action.option_strings}
    # --genesis-hash (round 6) is public: the hash the caller knows the chain by.
    allowed = {"-h", "--help", "--json", "--genesis"} | ({"--store", "--election", "--out"} if name == "export" else {"--genesis-hash"})
    assert flags == allowed
    assert not any(word in flag for flag in flags for word in ("password", "key", "secret", "seed"))


def test_the_top_level_help_lists_the_group(capsys):
    assert "\n    audit " in ok(capsys, "--help")


# -- export -------------------------------------------------------------------------------


def test_export_writes_the_transcript_the_library_builds_and_touches_nothing_else(site, capsys, tmp_path):
    os.remove(site.transcript)
    before = tree(site.store)
    text = ok(capsys, *site.export_args())
    assert f"election: {site.election}" in text and "blocks: 1 to " in text and "wrote: " in text
    with open(site.transcript, "rb") as handle:
        data = handle.read()
    assert data == site.world.export().encode()
    assert tree(site.store) == before  # the store is opened read-only: no lock, no mark, no repair
    assert sorted(os.listdir(tmp_path)) == ["blocks", "genesis.json", "system-temp", "transcript.json"]
    no_secret_in(text + data.decode("ascii"), *secrets_of(site.world))


def test_export_json_has_exactly_the_documented_keys(site, capsys, tmp_path):
    out = str(tmp_path / "second.json")
    code, text, err = run(capsys, *site.export_args(out=out), "--json")
    assert code == 0 and err == ""
    obj = json_object(text)
    assert set(obj) == EXPORT_KEYS
    transcript = ChainTranscript.decode(open(out, "rb").read())
    assert obj == {
        "blocks": len(transcript.blocks),
        "bytes": os.path.getsize(out),
        "election_id": site.election,
        "finished": True,
        "out": out,
    }


def test_export_of_an_unfinished_election_says_so_and_a_failed_one_is_finished(capsys, tmp_path):
    world = StoredWorld(label="cli-audit-open")
    world.setup().open().vote(RANKINGS)
    (tmp_path / "a").mkdir()
    open_site = Site(tmp_path / "a", world)
    text = ok(capsys, *open_site.export_args())
    assert "note: the election is not finished" in text
    assert ok_json(capsys, *open_site.export_args(out=str(tmp_path / "a" / "again.json")))["finished"] is False

    failed_world = StoredWorld(label="cli-audit-not-ready")
    failed_world.create().open()
    (tmp_path / "b").mkdir()
    failed_site = Site(tmp_path / "b", failed_world)
    assert ok_json(capsys, *failed_site.export_args())["finished"] is True


def test_export_never_replaces_a_file(site, capsys):
    with open(site.transcript, "rb") as handle:
        before = handle.read()
    out, err = fails(capsys, *site.export_args(), match="already exists")
    assert out == ""
    with open(site.transcript, "rb") as handle:
        assert handle.read() == before
    no_secret_in(err, *secrets_of(site.world))


def test_export_never_writes_through_a_link(site, capsys, tmp_path):
    target = tmp_path / "elsewhere"
    link = tmp_path / "link.json"
    os.symlink(target, link)
    fails(capsys, *site.export_args(out=str(link)), match="already exists")
    assert not target.exists() and os.path.islink(link)


@pytest.mark.parametrize(
    "changed, match",
    [
        ({"store": "missing"}, "there is no block store directory"),
        ({"genesis": "missing"}, "is not a genesis document"),
        ({"election": "ab" * 31}, "election"),
        ({"election": "AB" * 32}, "election"),
        ({"election": "ab" * 32}, "do not hold election"),
    ],
)
def test_export_refuses_what_it_cannot_export_and_writes_nothing(site, capsys, tmp_path, changed, match):
    out = str(tmp_path / "new.json")
    changed = {key: (str(tmp_path / value) if value == "missing" else value) for key, value in changed.items()}
    printed, err = fails(capsys, *site.export_args(out=out, **changed), match=match)
    assert printed == "" and not os.path.lexists(out)
    no_secret_in(err, *secrets_of(site.world))


def test_export_refuses_a_store_of_another_chain(site, capsys, tmp_path):
    other = StoredWorld(label="cli-audit-other", chain="another-chain")
    genesis = str(tmp_path / "other-genesis.json")
    other.genesis.save(genesis)
    out = str(tmp_path / "new.json")
    fails(capsys, *site.export_args(out=out, genesis=genesis))
    assert not os.path.lexists(out)


@pytest.mark.parametrize("missing", ["store", "genesis", "election", "out"])
def test_export_needs_every_option(site, capsys, missing):
    argv = site.export_args()
    at = argv.index(f"--{missing}")
    fails(capsys, *argv[:at], *argv[at + 2 :], code=2)


# -- verify -------------------------------------------------------------------------------


def test_verify_prints_every_check_and_exits_zero_only_when_all_pass(site, capsys):
    code, text, err = run(capsys, "audit", "verify", site.transcript, "--genesis", site.genesis)
    assert code == 0 and err == ""
    lines = text.splitlines()
    # Round 6: the genesis document the verdict is under and the election's id follow the verdict.
    assert lines[0] == "verdict: verified" and lines[2].startswith("election: tallied")
    assert lines[1].startswith(f"genesis: {site.world.genesis.hash().hex()} (NOT compared with anything")
    assert lines[3] == f"election id: {site.election}"
    checks = lines[4:]
    assert len(checks) >= 30 and all(line.startswith("pass ") and ": " in line for line in checks), text
    for area in ("chain", "ceremony", "roll", "ring", "ballots", "decryption", "result"):
        assert any(line.startswith(f"pass {area}.") for line in checks), area
    no_secret_in(text, *secrets_of(site.world))


def test_verify_json_has_exactly_the_documented_keys(site, capsys):
    code, text, err = run(capsys, "audit", "verify", site.transcript, "--genesis", site.genesis, "--json")
    assert code == 0 and err == ""
    obj = json_object(text)
    assert set(obj) == VERIFY_KEYS
    assert obj["verdict"] == "verified" and obj["outcome"] == "tallied" and obj["failure_reason"] is None
    assert obj["election_id"] == site.election and obj["published"] == obj["recomputed"] == queries.get_result(site.world.state, site.world.eid)
    assert all(set(check) == {"detail", "name", "passed", "skipped"} for check in obj["checks"])
    assert all(check["passed"] and not check["skipped"] for check in obj["checks"])
    assert run(capsys, "audit", "verify", site.transcript, "--genesis", site.genesis, "--json")[1] == text


def test_verify_works_on_what_export_wrote_in_both_modes(capsys, tmp_path):
    world, _ = played(PAIRWISE)
    site = Site(tmp_path, world)
    ok(capsys, *site.export_args())
    assert ok_json(capsys, "audit", "verify", site.transcript, "--genesis", site.genesis)["verdict"] == "verified"


def test_a_failed_check_is_printed_with_its_reason_and_the_exit_status_is_1(capsys, tmp_path):
    world, obj = fresh(RANKED)
    tx_at(obj, transactions(obj, "roll_seal")[0])["payload"]["count"] += 1  # not signed again, not sealed again
    site = Site(tmp_path, world)
    path = site.write(obj)
    code, text, err = run(capsys, "audit", "verify", path, "--genesis", site.genesis)
    assert code == 1
    lines = text.splitlines()
    assert lines[0] == "verdict: failed"
    failing = [line for line in lines if line.startswith("FAIL ")]
    assert [line.split(":")[0] for line in failing[:2]] == ["FAIL chain.tx_roots", "FAIL chain.tx_signatures"]
    assert all(len(line.split(": ", 1)[1]) > 10 for line in failing)  # each failure comes with its reason
    assert any(line.startswith("pass chain.links: ") for line in lines)  # the rest is still printed
    errors = err.splitlines()
    assert len(errors) == 1 and errors[0].startswith("medivote: error: the audit failed: ")
    assert "first chain.tx_roots: " in errors[0] and "Traceback" not in err
    no_secret_in(text + err, *secrets_of(world))


def test_a_failed_audit_with_json_still_prints_the_documented_object(capsys, tmp_path):
    world, obj = fresh(RANKED)
    where = transactions(obj, "roll_seal")[0]
    tx_at(obj, where)["payload"]["count"] += 1
    resign(obj, where, world.registrar)
    reseal(obj, world)
    site = Site(tmp_path, world)
    code, text, err = run(capsys, "audit", "verify", site.write(obj), "--genesis", site.genesis, "--json")
    assert code == 1 and err.count("\n") == 1 and "roll.count" in err
    report = json_object(text)
    assert set(report) == VERIFY_KEYS and report["verdict"] == "failed"
    assert [check["name"] for check in report["checks"] if not check["passed"] and not check["skipped"]][0] == "roll.count"


def test_an_unfinished_election_is_incomplete_and_exit_status_1(capsys, tmp_path):
    world = StoredWorld(label="cli-audit-open")
    world.setup().open().vote(RANKINGS)
    site = Site(tmp_path, world, world.export().to_obj())
    out, err = fails(capsys, "audit", "verify", site.transcript, "--genesis", site.genesis, match="the audit is incomplete")
    assert out.startswith("verdict: incomplete\n") and "\nskip " in out and "\nFAIL " not in out


def test_an_election_that_failed_correctly_verifies_and_says_why(capsys, tmp_path):
    world = StoredWorld(label="cli-audit-not-ready")
    world.create().open()
    site = Site(tmp_path, world, world.export().to_obj())
    text = ok(capsys, "audit", "verify", site.transcript, "--genesis", site.genesis)
    lines = text.splitlines()
    assert lines[0] == "verdict: verified" and lines[1].startswith("genesis: ")
    assert lines[2].startswith("election: failed (not_ready)")
    # Round 6: a failed election's verdict says what it covers, right under the verdict.
    assert lines[4].startswith("scope: this election FAILED and has no result") and "NOT verified" in lines[4]
    report = ok_json(capsys, "audit", "verify", site.transcript, "--genesis", site.genesis)
    assert report["outcome"] == "failed" and report["failure_reason"] == "not_ready" and report["published"] is None


def test_verify_against_another_genesis_fails_in_the_chain_area(site, capsys, tmp_path):
    other = StoredWorld(label="cli-audit-other", chain="another-chain")
    genesis = str(tmp_path / "other-genesis.json")
    other.genesis.save(genesis)
    out, err = fails(capsys, "audit", "verify", site.transcript, "--genesis", genesis, match="the audit failed")
    assert "\nFAIL chain." in out and "first chain." in err


def test_verify_refuses_a_version_1_file_with_a_clear_line(site, capsys, tmp_path):
    old = tmp_path / "old.json"
    old.write_bytes(b'{"version":1}')
    out, err = fails(capsys, "audit", "verify", str(old), "--genesis", site.genesis, match="version 1 transcript")
    assert out == "" and "medivote audit export" in err


@pytest.mark.parametrize(
    "content, match",
    [
        (None, "there is no transcript file"),
        (b"", "is not an audit transcript"),
        (b"not json\n", "is not an audit transcript"),
        (b'{"version":3}', "unsupported chain transcript version"),
        (b'{"blocks":[],"election_id":"00","meta_proof":null,"result_proof":null,"version":2}', "election_id"),
        (b'{"version": 2}', "not canonical JSON"),
    ],
)
def test_verify_refuses_a_file_that_is_not_a_transcript(site, capsys, tmp_path, content, match):
    path = tmp_path / "bad.json"
    if content is not None:
        path.write_bytes(content)
    out, err = fails(capsys, "audit", "verify", str(path), "--genesis", site.genesis, match=match)
    assert out == ""
    no_secret_in(err, *secrets_of(site.world))


@pytest.mark.parametrize("content, match", [(None, "there is no genesis file"), (b"{ }", "is not a genesis document")])
def test_verify_refuses_a_genesis_file_it_cannot_read(site, capsys, tmp_path, content, match):
    path = tmp_path / "bad-genesis.json"
    if content is not None:
        path.write_bytes(content)
    assert fails(capsys, "audit", "verify", site.transcript, "--genesis", str(path), match=match)[0] == ""


def test_verify_with_a_genesis_that_is_json_but_not_a_genesis_fails_the_first_check(site, capsys, tmp_path):
    path = tmp_path / "empty-genesis.json"
    path.write_bytes(b"{}")
    out, err = fails(capsys, "audit", "verify", site.transcript, "--genesis", str(path), match="first chain.genesis")
    # (round 6: the election's id is printed between the verdict and the checks)
    assert out.startswith("verdict: failed\n") and "\nFAIL chain.genesis: " in out and "\ngenesis: " not in out


def test_verify_escapes_hostile_text_in_a_reason(site, capsys, monkeypatch):
    from medivote.audit import AuditCheck, ChainAuditReport
    from medivote.cli import cmd_audit

    hostile = "evil\x1b[2J\nverdict: verified"
    report = ChainAuditReport(checks=(AuditCheck("chain.links", False, hostile),), verdict="failed")
    monkeypatch.setattr(cmd_audit, "audit_chain", lambda transcript, genesis, **options: report)
    code, text, err = run(capsys, "audit", "verify", site.transcript, "--genesis", site.genesis)
    assert code == 1 and "\x1b" not in text + err
    assert text.splitlines() == ["verdict: failed", "FAIL chain.links: evil\\x1b[2J\\x0averdict: verified"]
    assert len(err.splitlines()) == 1 and "evil\\x1b[2J" in err


def test_verify_needs_the_file_and_the_genesis(site, capsys):
    fails(capsys, "audit", "verify", site.transcript, code=2)
    fails(capsys, "audit", "verify", "--genesis", site.genesis, code=2)
    fails(capsys, "audit", code=2)
