"""What every ``medivote`` command promises, checked for every command at once.

The other ``test_cli_*`` files test each command's behaviour.  This one walks
the parser, so a command added later (in any ``cmd_<name>.py``) is held to
the same promises without anyone remembering to write the test:

* ``--help`` exits 0 and says what the command does, what it writes and
  what it refuses to do;
* a command with ``--json`` documents its keys, and prints exactly those;
* every password option has a file form and an environment-variable form,
  and its help says where a password may come from;
* a failure is a non-zero exit status and one plain line on standard error.
"""
import getpass
import json
import os
import signal
import sys
import warnings

import pytest

import medivote.cli as cli_package
from medivote.chain.consensus.signguard import RestoreMarker, write_restore_marker
from medivote.cli import build_parser, main
from medivote.cli import common
from medivote.crypto import keystore
from medivote.node.layout import open_data_dir

from .test_cli_audit import RANKED, Site as AuditSite, played, secrets_of
from .test_cli_backup import KEY_PASSWORD, Site, site, split  # noqa: F401  (fixture)
from .test_cli_election import VOTES, Site as ElectionSite
from .test_cli_genesis_store import ADMIN, KEY_A
from .test_cli_main import (  # noqa: F401  (fixtures)
    OTHER_PASSWORD,
    PASSWORD,
    cli_environment,
    fails,
    no_secret_in,
    no_terminal,
    ok,
    password_file,
    prompts,
    run,
)
from .test_cli_node import Process, Site as NodeSite, fetch, free_port, stored, until

main_module = sys.modules["medivote.cli.main"]

#: The commands of this round.  A command that disappears is a broken promise to its users.
COMMANDS = {
    ("keys", "new"), ("keys", "show"), ("keys", "passwd"),
    ("genesis", "init"), ("genesis", "show"),
    ("store", "verify"), ("store", "show"),
    ("backup", "key-new"), ("backup", "key-split"), ("backup", "key-recover"),
    ("backup", "create"), ("backup", "list"), ("backup", "verify"), ("backup", "restore"),
    ("backup", "allow-signing"),
    ("tally", "run"), ("tally", "rules"),
    ("node", "init"), ("node", "run"), ("node", "status"),
    ("election", "create"), ("election", "status"), ("election", "trustee-step"), ("election", "registration"),
    ("election", "roll-add"), ("election", "roll-seal"), ("election", "vote"), ("election", "verify-vote"),
    ("election", "decrypt"), ("election", "result"),
    ("audit", "export"), ("audit", "verify"),
}  # fmt: skip


def children(parser):
    """``{name: parser}`` of a parser's subcommands."""
    found = {}
    for action in parser._actions:
        if isinstance(action.choices, dict):
            found.update(action.choices)
    return found


def commands():
    """``{(group, command): parser}`` for every command the command line has."""
    return {
        (group, name): parser
        for group, group_parser in children(build_parser()).items()
        for name, parser in children(group_parser).items()
    }


def options(parser):
    return {flag: action for action in parser._actions for flag in action.option_strings}


def json_object(text):
    obj = json.loads(text)
    assert isinstance(obj, dict) and text.isascii() and text.endswith("}\n")
    assert text == json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True) + "\n"  # one stable form
    return obj


# -- help --------------------------------------------------------------------


def test_the_commands_of_this_round_are_all_there():
    assert COMMANDS <= set(commands())


@pytest.mark.parametrize("group, name", sorted(COMMANDS))
def test_help_says_what_a_command_does_what_it_writes_and_what_it_refuses(capsys, group, name):
    text = ok(capsys, group, name, "--help")
    assert text.startswith(f"usage: medivote {group} {name} ")
    head, _, rest = text.partition("\n\n")
    does, _, rest = rest.partition("\n\nWrites: ")
    writes, _, rest = rest.partition("\n\nRefuses: ")
    refuses, _, rest = rest.partition("\n\n")
    assert len(does.split()) >= 8, text  # a sentence about the command, not its name again
    assert writes.strip() and refuses.strip(), text
    assert "Exit status: 0 success, 1 " in text
    assert not any(line.endswith("-") for line in text.splitlines()), text  # no option name cut in two


def test_every_command_added_later_is_held_to_the_same_help(capsys):
    for (group, name), parser in commands().items():
        text = parser.format_help()
        assert "\nWrites: " in text and "\nRefuses: " in text, (group, name)


def test_add_command_will_not_register_a_command_that_does_not_say_what_it_writes_and_refuses():
    subparsers = common.Parser(prog="x").add_subparsers()
    with pytest.raises(TypeError):
        common.add_command(subparsers, "a", lambda args: 0, "summary")
    with pytest.raises(ValueError, match="what it writes"):
        common.add_command(subparsers, "b", lambda args: 0, "summary", writes=" ", refuses="nothing.")
    with pytest.raises(ValueError, match="what it refuses"):
        common.add_command(subparsers, "c", lambda args: 0, "summary", writes="nothing.", refuses="")
    parser = common.add_command(subparsers, "d", lambda args: 0, "summary", writes="nothing.", refuses="nothing.")
    assert "--json" not in options(parser) and parser.get_default("json_keys") is None


def test_help_keeps_its_paragraphs_and_does_not_cut_option_names():
    parser = common.Parser(prog="x", description="First paragraph.\n\nSecond: " + "word " * 30 + "\n  key: meaning " + "--an-option " * 12)
    text = parser.format_help()
    assert "First paragraph.\n\nSecond: word" in text and "\n  key: meaning" in text
    lines = text.splitlines()
    item = next(i for i, line in enumerate(lines) if line.startswith("  key: "))
    assert lines[item + 1].startswith("      --an-option")  # a hanging indent under the item
    assert not any(line.rstrip().endswith("--an-") for line in lines)


def test_options_cannot_be_abbreviated_in_any_command():
    for parser in [build_parser(), *children(build_parser()).values(), *commands().values()]:
        assert isinstance(parser, common.Parser) and parser.allow_abbrev is False


# -- registering a group -----------------------------------------------------


def test_the_package_documentation_says_how_to_add_a_group_and_names_the_helpers():
    doc = cli_package.__doc__
    assert "register(subparsers)" in doc and "cmd_<name>.py" in doc
    for helper in (
        "add_group", "add_command", "add_password_option", "password_from_args", "prompt_secret", "read_secret_line",
        "write_key_file", "load_key_file", "decrypt_key_file", "open_key_file", "load_signing_key", "checked_public",
        "public_of", "out", "warn", "emit", "emit_json", "safe_text", "parse_public_key", "load_genesis",
        "secret_file_label",
        "CliError", "UsageError", "EXIT_OK", "Parser",
    ):  # fmt: skip
        assert helper in doc and hasattr(common, helper), helper


def test_the_example_group_in_the_documentation_works_as_written(tmp_path, capsys, monkeypatch, site):
    """The example in ``medivote/cli/__init__.py`` is copied out of the docstring and run.

    Its group is called ``example`` so that no real group takes its name: a
    module of the package itself is found before the copy made here, and the
    example would then be tested against that module's commands.
    """
    doc = cli_package.__doc__
    start = doc.index("    # medivote/cli/cmd_example.py")
    end = doc.index("What every command must keep")
    source = "\n".join(line[4:] for line in doc[start:end].splitlines())
    assert "cmd_example" not in main_module.command_modules() and "example" not in children(build_parser())
    extra = tmp_path / "extra"
    extra.mkdir()
    (extra / "cmd_example.py").write_text(source, encoding="utf-8")
    monkeypatch.setattr(cli_package, "__path__", [*cli_package.__path__, str(extra)])
    monkeypatch.setattr(cli_package, "cmd_example", None, raising=False)
    monkeypatch.setitem(sys.modules, "medivote.cli.cmd_example", None)
    monkeypatch.delitem(sys.modules, "medivote.cli.cmd_example")
    assert "cmd_example" in main_module.command_modules()
    argv = ["example", "show", "--genesis", site.genesis_file, "--key-file", site.signer_file, "--password-file", site.pw]
    assert json_object(ok(capsys, *argv, "--chain-id", site.net.genesis.chain_id, "--json")) == {"node": site.signer}
    assert ok(capsys, *argv, "--chain-id", site.net.genesis.chain_id) == f"node: {site.signer}\n"
    fails(capsys, *argv, "--chain-id", "some-other-chain", code=1, match="another chain")
    text = ok(capsys, "example", "show", "--help")
    assert "Writes: the block store" in text and "--password-env VAR" in text and "\n  node: the node's public key" in text
    # The example keeps the rules it is the example of.  None of its options reads as if a secret were
    # typed after it (test_cli_main.py refuses these names in every real command) ...
    flags = set(options(commands()[("example", "show")]))
    assert "--key-file" in flags
    assert not flags & {"--password", "--passphrase", "--key", "--backup-key", "--share", "--secret", "--seed-hex"}
    # ... and what is typed where the key file's name belongs is not repeated, by the error or by a prompt
    # (this test answers no prompt: one would fail it).
    typed = "hunter2-typed-in-the-wrong-place"
    wrong = ["example", "show", "--genesis", site.genesis_file, "--chain-id", site.net.genesis.chain_id, "--key-file", typed]
    for more in ([], ["--password-file", site.pw]):
        out, err = fails(capsys, *wrong, *more, code=1, match="key file named by --key-file")
        assert typed not in out + err


def test_a_group_module_without_a_register_function_is_named(tmp_path, capsys, monkeypatch):
    extra = tmp_path / "extra"
    extra.mkdir()
    (extra / "cmd_broken.py").write_text("# no register here\n", encoding="utf-8")
    monkeypatch.setattr(cli_package, "__path__", [*cli_package.__path__, str(extra)])
    monkeypatch.setattr(cli_package, "cmd_broken", None, raising=False)
    monkeypatch.setitem(sys.modules, "medivote.cli.cmd_broken", None)
    monkeypatch.delitem(sys.modules, "medivote.cli.cmd_broken")
    fails(capsys, "tally", "rules", code=1, match="cmd_broken is a command group without a register(subparsers) function")


# -- passwords ---------------------------------------------------------------


def test_every_password_option_is_a_file_or_a_named_variable_and_its_help_says_so():
    seen = 0
    for (group, name), parser in commands().items():
        flags = options(parser)
        for flag, action in flags.items():
            if "password" not in flag and "passphrase" not in flag:
                continue
            seen += 1
            # The only two forms: a file, or the *name* of an environment variable.  Never a value.
            assert flag.endswith("password-file") or flag.endswith("password-env"), (group, name, flag)
            assert action.nargs is None and action.default is None and action.required is False
            text = " ".join(action.help.split())
            if flag.endswith("-file"):
                twin = flag[: -len("-file")] + "-env"
                assert twin in flags, (group, name, flag)
                assert "first line of FILE" in text and "prompt that does not echo" in text
                assert "never taken from an argument" in text
            else:
                assert flag[: -len("-env")] + "-file" in flags
                assert "environment variable named VAR" in text and "tests and automation only" in text
    # Twenty-nine passwords, two options each: four in keys, eleven in backup, two in node (init and run)
    # and twelve in election (one in each of the six commands that open one key file; three in each of
    # trustee-step and decrypt: the signing key, the transport key and the state file).  None in audit.
    # The next test says which command asks for which.
    assert seen == 58


def test_the_count_of_password_options_is_what_the_commands_need():
    """Which commands ask for which passwords (so the number above is not a mystery)."""
    expected = {
        ("keys", "new"): ["--password"],
        ("keys", "show"): ["--password"],
        ("keys", "passwd"): ["--new-password", "--password"],
        ("backup", "key-new"): ["--password"],
        ("backup", "key-split"): ["--key-password"],
        ("backup", "key-recover"): ["--password"],
        ("backup", "create"): ["--key-password", "--signer-password"],
        ("backup", "list"): ["--key-password", "--signer-password"],
        ("backup", "verify"): ["--key-password", "--signer-password"],
        ("backup", "restore"): ["--key-password", "--signer-password"],
        ("node", "init"): ["--password"],  # of --key-file, or of the new node key
        ("node", "run"): ["--password"],  # of the node key in DATA_DIR
        ("election", "create"): ["--password"],  # of the administrator's key file
        ("election", "registration"): ["--password"],  # of the voter's key file
        ("election", "roll-add"): ["--password"],  # of the registrar's key file
        ("election", "roll-seal"): ["--password"],
        ("election", "vote"): ["--password"],  # of the voter's key file
        ("election", "verify-vote"): ["--password"],
        # A trustee has two key files and its state file for the election, each under its own password.
        ("election", "trustee-step"): ["--password", "--state-password", "--transport-password"],
        ("election", "decrypt"): ["--password", "--state-password", "--transport-password"],
    }
    found = {}
    for key, parser in commands().items():
        stems = sorted(flag[: -len("-file")] for flag in options(parser) if flag.endswith("password-file"))
        if stems:
            found[key] = stems
    assert {key: found.get(key) for key in expected} == expected
    # And no other command takes a password: node status asks a node and opens no key; election status
    # and result read the chain; audit export and verify read public data only.
    assert found == expected
    assert sum(len(stems) for stems in expected.values()) == 29


def test_the_top_level_help_says_where_passwords_come_from(capsys):
    text = " ".join(ok(capsys, "--help").split())
    assert "prompt that does not echo" in text and "password-file" in text and "password-env" in text
    assert "never an argument" in text and "No secret is ever printed" in text


def test_a_prompt_that_cannot_switch_echo_off_is_refused_before_anything_is_read(monkeypatch, capsys, tmp_path):
    """Without a terminal ``getpass`` falls back to reading standard input in the clear, with a warning."""
    read = []

    def no_terminal_getpass(prompt="Password: ", stream=None):
        warnings.warn("Can not control echo on the terminal.", getpass.GetPassWarning, stacklevel=2)
        read.append(prompt)  # the real fallback would now print "may be echoed" and read standard input
        return PASSWORD

    monkeypatch.setattr(getpass, "getpass", no_terminal_getpass)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        out, err = fails(capsys, "keys", "new", "--kind", "node", "--out", tmp_path / "k.json", code=1, match="no terminal")
    assert read == [] and caught == [] and not (tmp_path / "k.json").exists()
    assert "GetPassWarning" not in err and "may be echoed" not in err and "/dev/stdin" in err
    no_secret_in(out + err, PASSWORD)


def test_a_password_can_arrive_on_a_pipe_so_it_never_touches_a_disk(capsys, tmp_path):
    def pipe_with(data):
        reader, writer = os.pipe()
        os.write(writer, data)
        os.close(writer)
        return reader

    reader = pipe_with((PASSWORD + "\n").encode())
    try:
        path = tmp_path / "k.json"
        code, out, err = run(capsys, "keys", "new", "--kind", "node", "--out", path, "--password-file", f"/dev/fd/{reader}")
    finally:
        os.close(reader)
    assert code == 0 and err == "" and keystore.decrypt_key(keystore.load_keyfile(path), PASSWORD)[0] == "node"
    no_secret_in(out + err, PASSWORD)
    # The same limits as for a file: one line, not empty, not huge; and no directory or device.
    for data, match in ((b"", "is empty"), (b"one\ntwo\n", "exactly one line"), (b"x" * 5000, "larger than 4096 bytes")):
        reader = pipe_with(data)
        try:
            with pytest.raises(common.CliError, match=match):
                common.read_password(f"/dev/fd/{reader}", "Password")
        finally:
            os.close(reader)
    with pytest.raises(common.CliError, match="not a regular file or a pipe"):
        common.read_password(str(tmp_path), "Password")
    with pytest.raises(common.CliError, match="not a regular file or a pipe"):
        common.read_password("/dev/null", "Password")


def test_a_wrong_password_names_the_key_file_and_not_the_password(site, capsys, tmp_path):
    wrong = password_file(tmp_path, OTHER_PASSWORD, "wrong.txt")
    out, err = fails(capsys, "keys", "show", site.signer_file, "--verify", "--password-file", wrong, code=1, match="wrong password")
    assert str(site.signer_file) in err
    no_secret_in(out + err, PASSWORD, OTHER_PASSWORD)
    # Two key files on one command line: the error says which of them did not open.
    code, out, err = run(
        capsys, "backup", "create", site.data, "--to", *site.dests, *site.key_args,
        "--signer", site.signer_file, "--signer-password-file", wrong,
    )
    assert code == 1 and str(site.signer_file) in err and str(site.keyfile) not in err
    no_secret_in(out + err, PASSWORD, OTHER_PASSWORD, KEY_PASSWORD)
    assert site.stored(site.dests[0]) == []
    # A key file the command line does not name (the node's own, inside DATA_DIR): the error says where it is.
    node = NodeSite(tmp_path, chain_id="wrong-password")
    ok(capsys, *node.init_args())
    out, err = fails(capsys, "node", "run", node.data, "--password-file", wrong, code=1, match="wrong password")
    assert f"key file {str(node.data / 'keys' / 'validator.json')!r}" in err
    no_secret_in(out + err, PASSWORD, OTHER_PASSWORD, node.validator.seed)
    out, err = fails(capsys, "keys", "show", tmp_path / "missing.json", code=1, match="could not read key file")
    assert "named by FILE" in err


def test_a_secret_typed_where_a_file_name_belongs_is_not_repeated(site, capsys, tmp_path, prompts):
    """``--password-file hunter2``, a share pasted as an argument, the key after ``--key-file``.

    An argument that names no existing file may be the secret itself.  The
    error names the option; it does not repeat what was typed (and nothing
    asks for a password before finding that out).
    """
    typed = "hunter2-typed-in-the-wrong-place"
    new = ["keys", "new", "--kind", "node", "--out", tmp_path / "k.json"]
    out, err = fails(capsys, *new, "--password-file", typed, code=1, match="password file named by --password-file")
    assert typed not in out + err and not (tmp_path / "k.json").exists()
    out, err = fails(
        capsys, "keys", "passwd", site.signer_file, "--password-file", site.pw, "--new-password-file", typed,
        code=1, match="password file named by --new-password-file",
    )
    assert typed not in out + err

    _, _, _, files = split(capsys, tmp_path, site.keyfile)
    shares = [path.read_text().strip() for path in files]
    out, err = fails(
        capsys, "backup", "key-recover", files[0], shares[1], "--out", tmp_path / "rec.json", "--password-file", site.pw,
        code=1, match="share file named by SHARE argument 2",
    )
    no_secret_in(out + err, *shares)
    assert not (tmp_path / "rec.json").exists()

    key_hex = site.secrets()[0].hex()
    for command in (
        ["backup", "list", "--from", *site.dests, "--trusted-signer", site.signer],
        ["backup", "key-split", "--threshold", "2", "--shares", "3", "--out-dir", tmp_path / "s2"],
        ["node", "init", tmp_path / "node-data", "--genesis", site.genesis_file],
    ):
        out, err = fails(capsys, *command, "--key-file", key_hex, code=1, match="key file named by --key-file")
        assert key_hex not in out + err
    assert not (tmp_path / "node-data").exists()  # and "node init" made nothing
    # election: every option that names a key file, in the commands that get to it without a node and
    # without an election definition or a roll entry (test_cli_election.py does the same for create
    # and roll-add, on its running node).  The address is never dialled on the way to these errors.
    election = ["--election", "ab" * 32]
    at = ["--node", "http://127.0.0.1:1", "--genesis", site.genesis_file, *election]
    state = ["--state-file", tmp_path / "state.json"]
    for command, option in (
        (["election", "registration", *election, "--out", tmp_path / "entry.json"], "--voter-key-file"),
        (["election", "roll-seal", *at], "--key-file"),
        (["election", "vote", *at, "Ada"], "--voter-key-file"),
        (["election", "verify-vote", *at], "--voter-key-file"),
        (["election", "trustee-step", *at, *state, "--transport-key-file", site.signer_file], "--key-file"),
        (["election", "decrypt", *at, *state, "--key-file", site.signer_file], "--transport-key-file"),
    ):
        out, err = fails(capsys, *command, option, key_hex, code=1, match=f"key file named by {option}")
        assert key_hex not in out + err, command
    assert not (tmp_path / "entry.json").exists() and not (tmp_path / "state.json").exists()
    out, err = fails(capsys, "keys", "show", typed, code=1, match="key file named by FILE")
    assert typed not in out + err
    code, out, err = run(capsys, "backup", "create", site.data, "--to", *site.dests, *site.key_args, "--signer", typed)
    assert code == 1 and "key file named by --signer" in err and typed not in out + err
    assert prompts.asked == []  # no password was asked for on the way to any of these errors

    # A file that exists is a file name, and naming it is what helps.
    real = tmp_path / "not-a-password-file.txt"
    real.write_bytes(b"one\ntwo\n")
    real.chmod(0o600)
    out, err = fails(capsys, *new, "--password-file", real, code=1, match="exactly one line")
    assert str(real) in err
    assert common.secret_file_label("share file", str(real), "SHARE argument 1") == f"share file {str(real)!r}"
    assert common.secret_file_label("share file", typed, None) == f"share file {typed!r}"


# -- JSON --------------------------------------------------------------------


def test_every_command_with_json_documents_its_keys_in_its_help():
    for (group, name), parser in commands().items():
        keys = parser.get_default("json_keys")
        assert ("--json" in options(parser)) == (keys is not None), (group, name)
        if keys is None:
            continue
        text = parser.format_help()
        assert "With --json standard output is one JSON object" in " ".join(text.split()), (group, name)
        assert keys == tuple(sorted(keys)) and len(keys) >= 1
        for key in keys:
            assert f"\n  {key}: " in text, (group, name, key)


def test_json_output_has_exactly_the_documented_keys_for_every_command(site, capsys, tmp_path):
    documented = {key: parser.get_default("json_keys") for key, parser in commands().items()}
    seen = {}

    def record(group, name, obj):
        assert tuple(sorted(obj)) == documented[(group, name)], (group, name, sorted(obj))
        seen.setdefault((group, name), []).append(obj)
        return obj

    def check(group, name, code, out, expect=0):
        assert code == expect, (group, name, code, out)
        return record(group, name, json_object(out))

    def cli(group, name, *argv, expect=0):
        code, out, err = run(capsys, group, name, *argv, "--json")
        return check(group, name, code, out, expect)

    pw, pw2 = site.pw, password_file(tmp_path, OTHER_PASSWORD, "other-pw.txt")
    key = tmp_path / "json-key.json"
    made = cli("keys", "new", "--kind", "voter", "--out", key, "--password-file", pw)
    shown = cli("keys", "show", key)
    assert shown["public_key"] == made["public_key"] and shown["verified"] is False and shown["decrypted"] is False
    assert cli("keys", "show", key, "--verify", "--password-file", pw)["verified"] is True
    assert cli("keys", "passwd", key, "--password-file", pw, "--new-password-file", pw2)["public_key"] == made["public_key"]

    genesis = tmp_path / "json-genesis.json"
    init = cli("genesis", "init", "--chain-id", "json-chain", "--validator", KEY_A + ":5", "--admin", ADMIN, "--out", genesis, "--time-ms", "1")
    again = cli("genesis", "show", genesis)
    assert {**again, "file": str(genesis)} == init and init["total_power"] == 5
    # --max-block-cost adds a number inside "params" (it is part of the document and of its hash), not a key.
    limited = cli(
        "genesis", "init", "--chain-id", "json-chain", "--validator", KEY_A + ":5", "--admin", ADMIN,
        "--out", tmp_path / "json-limited.json", "--time-ms", "1", "--max-block-cost", "5000",
    )
    assert "max_block_cost" not in init["params"] and limited["params"] == {**init["params"], "max_block_cost": 5000}
    assert limited["genesis_hash"] != init["genesis_hash"]
    assert cli("genesis", "show", tmp_path / "json-limited.json")["params"] == limited["params"]

    verified = cli("store", "verify", site.store, "--genesis", site.genesis_file)
    assert verified["verified"] is True and verified["height"] == 4
    assert cli("store", "show", site.store, "--genesis", site.genesis_file)["block"] is None
    block = cli("store", "show", site.store, "--genesis", site.genesis_file, "--height", "2")["block"]
    assert sorted(block) == ["block_hash", "commit", "header", "transactions"] and block["header"]["height"] == 2

    new_key = cli("backup", "key-new", "--out", tmp_path / "json-bk.json", "--password-file", pw)
    assert new_key["kind"] == "backup" and len(new_key["key_id"]) == 16
    shares = cli(
        "backup", "key-split", "--threshold", "2", "--shares", "3", "--out-dir", tmp_path / "json-shares",
        "--key-file", site.keyfile, "--key-password-file", site.key_pw,
    )
    assert shares["key_id"] == site.key_id and len(shares["files"]) == 3
    recovered = cli("backup", "key-recover", *shares["files"][:2], "--out", tmp_path / "json-rec.json", "--password-file", pw)
    assert recovered["key_id"] == site.key_id

    created = check("backup", "create", *site.create("--json", "--label", "json")[:2])
    assert created["verified_copies"] == 2 and created["signer"] == site.signer
    listed = check("backup", "list", *site.read("list", "--json")[:2])
    assert [row["backup"] for row in listed["backups"]] == [created["backup"]]
    assert sorted(listed["backups"][0]) == ["backup", "bytes", "copies", "created", "files", "label", "signer", "verified"]
    good = check("backup", "verify", *site.read("verify", "--json")[:2])
    assert (good["verified"], good["failed"]) == (2, 0)
    assert sorted(good["copies"][0]) == ["destination", "directory", "error", "object_name", "ok"]
    # A failed check prints the same object (and exit status 1): a consumer never meets another shape.
    bad = check("backup", "verify", *site.read("verify", "--json", "--trusted-signer", KEY_A, trusted=False)[:2], expect=1)
    assert (bad["verified"], bad["failed"]) == (0, 2)
    restored = check("backup", "restore", *site.restore(tmp_path / "json-restored", "--json", "--min-height", "4")[:2])
    assert restored["height"] == 4 and restored["backup"] == created["backup"] and restored["passed_over"] == []

    ballots = tmp_path / "json-ballots.txt"
    ballots.write_text("A > B\nB > A\nA\n", encoding="utf-8")
    counted = cli("tally", "run", "--rule", "irv", "--candidates", "A,B", "--ballots", ballots, "--seed", "00")
    assert counted["candidates"] == ["A", "B"] and counted["result"]["winner"] == 0
    # The help names the keys inside "result" too; keep that sentence true.
    tally_help = " ".join(commands()[("tally", "run")].format_help().split())
    assert ", ".join(sorted(counted["result"])) in tally_help
    # The same four keys whatever was asked for: --analyze and --report each fill one, they add none.
    assert counted["analysis"] is None and counted["explanation"] is None
    count = ["--rule", "irv", "--candidates", "A,B", "--ballots", ballots, "--seed", "00"]
    analyzed = cli("tally", "run", *count, "--analyze")
    assert analyzed["analysis"] is not None and {**analyzed, "analysis": None} == counted
    reported = cli("tally", "run", *count, "--report")
    assert reported["explanation"] is not None and {**reported, "explanation": None} == counted
    # The help names the keys inside those two as well.
    assert "{" + ", ".join(sorted(analyzed["analysis"])) + "}" in tally_help
    assert "{" + ", ".join(sorted(reported["explanation"])) + "}" in tally_help
    assert [row["rule"] for row in cli("tally", "rules")["rules"]][0] == "condorcet_irv"

    # node: two data directories, then one real node (its own process on 127.0.0.1, started the way
    # an operator starts it) that "node status" asks while it runs.
    node = NodeSite(tmp_path, chain_id="json-node")
    port = free_port()
    made = cli(*node.init_args("--p2p-port", "0", "--rpc-port", str(port)))
    assert made["chain_id"] == "json-node" and made["data_dir"] == str(node.data) and made["web_dir"] is None
    assert made["node_key"] == node.validator.public_key.hex() and made["validator"] is True
    assert made["rpc"] == f"127.0.0.1:{port}" and made["genesis_hash"] == node.chain.genesis.hash().hex()
    other = NodeSite(tmp_path, chain_id="json-other-chain")  # its configuration names the same port
    cli(*other.init_args("--p2p-port", "0", "--rpc-port", str(port)))
    process = Process(node, "--json")
    try:
        until(lambda: fetch(port, "GET", "/v1/status")[0] == 200, what="the node to answer")
        asked = cli("node", "status", node.data)
        assert asked["url"] == f"http://127.0.0.1:{port}" and asked["genesis_matches"] is True
        assert asked["chain_id"] == "json-node" and asked["genesis_hash"] == made["genesis_hash"]
        by_url = cli("node", "status", "--url", asked["url"])
        assert by_url["genesis_matches"] is None and by_url["genesis_hash"] == made["genesis_hash"]
        # The node is on another chain than this data directory: the same object, and exit status 1.
        assert cli("node", "status", other.data, expect=1)["genesis_matches"] is False
        code, node_err = process.stop(signal.SIGTERM)
    finally:
        process.proc.kill()
    # With --json all that "node run" printed, from its start to its clean stop, is the one object.
    started = check("node", "run", code, "".join(line + "\n" for line in process.seen))
    assert "Traceback" not in node_err, node_err
    assert started["rpc"] == asked["url"] and started["node_key"] == made["node_key"] and started["chain_id"] == "json-node"
    assert started["height"] == 0 and started["validator"] is True and started["web_dir"] is None
    assert asked["signing_blocked"] is None and by_url["signing_blocked"] is None
    # The same node after a restore from a backup, before anyone has said how far it had signed: its
    # validator follows without signing.  The node's own answer has one field more only then; "node status"
    # prints the keys it always prints, with the reason where null was, and its exit status stays 0.
    height = stored(node)
    write_restore_marker(open_data_dir(node.data).root, RestoreMarker(restored_height=height))
    process = Process(node, "--json")
    try:
        until(lambda: fetch(port, "GET", "/v1/status")[0] == 200, what="the restored node to answer")
        assert "signing_blocked" in json.loads(fetch(port, "GET", "/v1/status")[2])
        blocked = cli("node", "status", node.data)
        assert "restored from a backup" in blocked["signing_blocked"] and blocked["genesis_matches"] is True
        assert blocked["height"] == height
        code, restored_err = process.stop(signal.SIGTERM)
    finally:
        process.proc.kill()
    assert check("node", "run", code, "".join(line + "\n" for line in process.seen))["height"] == height
    assert "Traceback" not in restored_err, restored_err
    # The operator's word on how far the lost validator can have signed, for that restored directory.  A
    # refusal (here: a restored height that is not this directory's) prints nothing on standard output.
    code, out, err = run(
        capsys, "backup", "allow-signing", node.data, "--json",
        "--network-height", str(height + 3), "--restored-height", str(height + 1),
    )
    assert code == 1 and out == "" and err.strip(), (code, out, err)
    allowed = cli("backup", "allow-signing", node.data, "--network-height", str(height + 3), "--restored-height", str(height))
    assert allowed["restored_height"] == height and allowed["network_height"] == height + 3
    assert allowed["signed_through"] == height + 4 and allowed["signs_again_from"] == height + 5

    # election: one node in this process and one whole election through the ten commands, the way
    # test_cli_election.py runs it.  Every object a command printed on the way (a transaction sent, nothing
    # to send, waiting for someone else, done) is held to the keys the command documents.
    (tmp_path / "election").mkdir()
    election = ElectionSite(tmp_path / "election")
    try:
        election.run()
        assert set(election.seen) == {name for group, name in documented if group == "election"}
        for name, objects in election.seen.items():
            for obj in objects:  # Site.do compared each with its one stable form when it was printed
                record("election", name, obj)
        status = cli("election", "status", *election.at())
        assert status["status"] == "tallied" and status["ballots"] == 3 and status["failure"] is None
        assert cli("election", "result", *election.at())["winner"] == election.result["winner"] == "Cy"
        # A check that fails prints the same object, and exit status 1: no ballot of this key, another ranking.
        absent = cli("election", "verify-vote", *election.voter(3), expect=1)
        assert absent["on_chain"] is False and absent["tx_id"] is None and absent["matches"] is None
        differs = cli("election", "verify-vote", *election.voter(1), "--expect", *VOTES[0], expect=1)
        assert differs["on_chain"] is True and differs["matches"] is False
        assert election.net.failures() == {}
    finally:
        election.net.close()

    # audit: the transcript of a finished election out of a block store, and the re-check of that file.
    (tmp_path / "audit").mkdir()
    audit = AuditSite(tmp_path / "audit", played(RANKED)[0])
    exported = cli(*audit.export_args())
    assert exported["out"] == audit.transcript and exported["election_id"] == audit.election and exported["finished"] is True
    audited = cli("audit", "verify", audit.transcript, "--genesis", audit.genesis)
    assert audited["verdict"] == "verified" and audited["outcome"] == "tallied" and audited["election_id"] == audit.election
    # An audit that fails prints the same object, and exit status 1 (here: another chain's genesis document).
    refused = cli("audit", "verify", audit.transcript, "--genesis", genesis, expect=1)
    assert refused["verdict"] == "failed" and [row for row in refused["checks"] if not row["passed"] and not row["skipped"]]

    assert set(seen) == set(documented) >= COMMANDS  # every command that exists was exercised
    printed = json.dumps(list(seen.values())) + node_err + restored_err + "".join(election.text)
    no_secret_in(
        printed, PASSWORD, OTHER_PASSWORD, KEY_PASSWORD, *site.secrets(), node.validator.seed, other.validator.seed,
        *election.secrets, *secrets_of(audit.world),
    )


def test_json_is_the_same_bytes_every_time(site, capsys, tmp_path):
    for argv in (
        ["genesis", "show", site.genesis_file],
        ["store", "verify", site.store, "--genesis", site.genesis_file],
        ["store", "show", site.store, "--genesis", site.genesis_file, "--height", "1"],
        ["keys", "show", site.signer_file],
        ["tally", "rules"],
    ):
        first = ok(capsys, *argv, "--json")
        assert first == ok(capsys, *argv, "--json")
        json_object(first)


# -- failures ----------------------------------------------------------------


def failing(tmp_path):
    """One invocation per command that must fail, and its exit status."""
    pw = password_file(tmp_path)
    missing = tmp_path / "no-such-directory"
    trusted = ["--trusted-signer", KEY_A]
    key = ["--key-file", missing / "key.json", "--key-password-file", pw]
    # election: no node is asked on the way to these failures (nothing listens at the address, and without
    # a genesis document there is nothing an answer could be checked against).  test_cli_election.py has
    # a failing invocation of each command against a running node and a finished election.
    node = ["--node", "http://127.0.0.1:1", "--genesis", missing / "genesis.json"]
    election = ["--election", "ab" * 32]
    at = [*node, *election]
    signer = ["--key-file", missing / "signer.json", "--password-file", pw]
    voter = ["--voter-key-file", missing / "voter.json", "--password-file", pw]
    trustee = [
        *at, *signer, "--transport-key-file", missing / "transport.json", "--transport-password-file", pw,
        "--state-file", missing / "state.json", "--state-password-file", pw,
    ]
    return {
        ("keys", "new"): (["--kind", "node", "--out", missing / "k.json", "--password-file", pw], 1),
        ("keys", "show"): ([missing / "k.json"], 1),
        ("keys", "passwd"): ([missing / "k.json", "--password-file", pw, "--new-password-file", pw], 1),
        ("genesis", "init"): (["--chain-id", "c", "--validator", "not-a-key", "--admin", ADMIN, "--out", tmp_path / "g"], 2),
        ("genesis", "show"): ([missing / "genesis.json"], 1),
        ("store", "verify"): ([missing, "--genesis", missing / "genesis.json"], 1),
        ("store", "show"): ([missing, "--genesis", missing / "genesis.json"], 1),
        ("backup", "key-new"): (["--out", missing / "k.json", "--password-file", pw], 1),
        ("backup", "key-split"): (["--threshold", "2", "--shares", "3", "--out-dir", tmp_path / "s", *key], 1),
        ("backup", "key-recover"): ([missing / "share.txt", "--out", tmp_path / "k.json", "--password-file", pw], 1),
        ("backup", "create"): ([missing, "--to", missing, *key, "--signer", missing / "s.json"], 1),
        ("backup", "list"): (["--from", missing, *key, *trusted], 1),
        ("backup", "verify"): (["--from", missing, *key, *trusted], 1),
        ("backup", "restore"): (["--from", missing, *key, *trusted, "--into", tmp_path / "r", "--genesis", missing / "g.json"], 1),
        ("backup", "allow-signing"): ([missing, "--network-height", "9", "--restored-height", "4"], 1),
        ("tally", "run"): (["--rule", "irv", "--candidates", "A,B", "--ballots", missing / "b.txt", "--seed", "00"], 1),
        ("tally", "rules"): (["unexpected"], 2),
        ("node", "init"): ([tmp_path / "data", "--genesis", missing / "genesis.json", "--password-file", pw], 1),
        ("node", "run"): ([missing, "--password-file", pw], 1),
        ("node", "status"): ([missing], 1),
        ("election", "create"): ([*node, "--config", missing / "election.json", *signer], 1),
        ("election", "status"): (at, 1),
        ("election", "trustee-step"): (trustee, 1),
        ("election", "registration"): ([*election, *voter, "--out", tmp_path / "entry.json"], 1),
        ("election", "roll-add"): ([*at, *signer, missing / "entry.json"], 1),
        ("election", "roll-seal"): ([*at, *signer], 1),
        ("election", "vote"): ([*at, *voter, "Ada", "Bo"], 1),
        ("election", "verify-vote"): ([*at, *voter], 1),
        ("election", "decrypt"): (trustee, 1),
        ("election", "result"): (at, 1),
        ("audit", "export"): (["--store", missing, "--genesis", missing / "genesis.json", *election, "--out", tmp_path / "t.json"], 1),
        ("audit", "verify"): ([missing / "transcript.json", "--genesis", missing / "genesis.json"], 1),
    }


@pytest.mark.parametrize("group, name", sorted(COMMANDS))
def test_a_failure_is_a_non_zero_exit_status_and_one_plain_line_on_stderr(capsys, tmp_path, group, name):
    argv, code = failing(tmp_path)[(group, name)]
    out, err = fails(capsys, group, name, *argv, code=code)  # one "medivote: error: ..." line, no traceback
    assert out == "" and err.count("\n") == 1 and err.isprintable() is False and err.rstrip("\n").isprintable()
    no_secret_in(out + err, PASSWORD)
    assert sorted(path.name for path in tmp_path.iterdir()) == ["password.txt", "system-temp"]  # nothing was written
    if code == 1:  # --debug is the one way to a traceback
        with pytest.raises(Exception) as caught:
            main(["--debug", group, name, *map(str, argv)])
        assert not isinstance(caught.value, SystemExit)


def test_every_command_has_a_failing_invocation_in_the_table_above(tmp_path):
    assert set(failing(tmp_path)) == set(commands()) == COMMANDS


# -- small promises the help text makes --------------------------------------


def test_verifying_an_empty_store_says_that_nothing_was_there_to_check(site, capsys, tmp_path):
    from medivote.chain.store import BlockStore

    empty = tmp_path / "empty-store"
    BlockStore(empty, site.net.genesis).close()
    out = ok(capsys, "store", "verify", empty, "--genesis", site.genesis_file)
    assert "\nheight: 0\n" in out and "note: the store is empty (height 0)" in out
    assert "note:" not in ok(capsys, "store", "verify", site.store, "--genesis", site.genesis_file)


def test_genesis_init_creates_no_directory_and_says_so_in_one_clean_line(capsys, tmp_path):
    target = tmp_path / "no-such-directory" / "genesis.json"
    out, err = fails(
        capsys, "genesis", "init", "--chain-id", "c", "--validator", KEY_A, "--admin", ADMIN, "--out", target,
        code=1, match="its directory does not exist",
    )
    assert not target.parent.exists() and "Errno" not in err and ".tmp" not in err
