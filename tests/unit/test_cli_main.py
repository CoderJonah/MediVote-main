"""The command line's frame: dispatch, exit codes, one-line errors, passwords, safe output.

Everything runs in-process through ``main(argv)``; nothing starts a
subprocess, and every file lives under pytest's ``tmp_path``.  The helpers
at the top are shared by the other ``test_cli_*`` files.
"""
import argparse
import getpass
import json
import os
import stat
import sys
import tempfile

import pytest

import medivote.cli as cli_package
from medivote.cli import build_parser, main
from medivote.cli import common
from medivote.crypto import keystore
from medivote.errors import CryptoError, StorageError

main_module = sys.modules["medivote.cli.main"]

PASSWORD = "correct horse battery staple"
OTHER_PASSWORD = "Tr0ub4dor&3 is a different one"
GROUPS = ["audit", "backup", "election", "genesis", "keys", "node", "store", "tally"]
#: Environment variables the tests name with --password-env; the command line knows no name by itself.
PASSWORD_VAR = "MEDIVOTE_TEST_PASSWORD"
NEW_PASSWORD_VAR = "MEDIVOTE_TEST_NEW_PASSWORD"


class Prompts:
    """Stands in for ``getpass.getpass``: hands out queued answers and records what was asked."""

    def __init__(self):
        self.answers = []
        self.asked = []

    def will_answer(self, *answers):
        self.answers.extend(answers)
        return self

    def __call__(self, prompt="Password: ", stream=None):
        self.asked.append(prompt)
        if not self.answers:
            raise AssertionError(f"unexpected prompt: {prompt!r}")
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer


@pytest.fixture(autouse=True)
def cli_environment(tmp_path, monkeypatch):
    """Cheap key derivation, no stray environment, and temporary files inside tmp_path."""
    monkeypatch.setattr(common, "SCRYPT_N", 2**10)
    monkeypatch.delenv(PASSWORD_VAR, raising=False)
    monkeypatch.delenv(NEW_PASSWORD_VAR, raising=False)
    (tmp_path / "system-temp").mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(tmp_path / "system-temp"))


@pytest.fixture
def prompts(monkeypatch):
    """Every prompt in a test must be expected: an unexpected one fails instead of waiting for a terminal."""
    fake = Prompts()
    monkeypatch.setattr(getpass, "getpass", fake)
    return fake


@pytest.fixture(autouse=True)
def no_terminal(request, monkeypatch):
    """A test that does not ask for ``prompts`` must never reach a real prompt."""
    if "prompts" not in request.fixturenames:

        def refuse(prompt="", stream=None):
            raise AssertionError(f"unexpected prompt: {prompt!r}")

        monkeypatch.setattr(getpass, "getpass", refuse)


def run(capsys, *argv):
    """``main(argv)`` in-process: ``(exit status, standard output, standard error)``."""
    capsys.readouterr()
    code = main([os.fspath(item) for item in argv])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def ok(capsys, *argv):
    """Run a command that must succeed and return its standard output."""
    code, out, err = run(capsys, *argv)
    assert code == 0, (code, out, err)
    return out


def ok_json(capsys, *argv):
    return json.loads(ok(capsys, *argv, "--json"))


def fails(capsys, *argv, code=1, match=None):
    """Run a command that must fail with ``code``: nothing but one error line on standard error."""
    got, out, err = run(capsys, *argv)
    assert got == code, (got, out, err)
    lines = [line for line in err.splitlines() if not line.startswith("medivote: warning: ")]
    assert len(lines) == 1 and lines[0].startswith("medivote: error: "), err
    assert "Traceback" not in err
    if match is not None:
        assert match in lines[0], err
    return out, err


def password_file(tmp_path, password=PASSWORD, name="password.txt"):
    path = tmp_path / name
    path.write_text(password + "\n", encoding="utf-8")
    path.chmod(0o600)
    return path


def no_secret_in(text, *secrets):
    """Assert that no secret appears in ``text`` in any of the forms it could be printed in."""
    for secret in secrets:
        forms = [secret] if isinstance(secret, str) else [secret.hex(), secret.hex().upper(), repr(secret)]
        if isinstance(secret, bytes):
            try:
                forms.append(secret.decode("ascii"))
            except UnicodeDecodeError:
                pass
        for form in forms:
            assert form and form not in text


def secret_in_keyfile(path, password=PASSWORD):
    return keystore.decrypt_key(keystore.load_keyfile(path), password)[1]


def mode_of(path):
    return stat.S_IMODE(os.lstat(path).st_mode)


# -- dispatch and exit codes -------------------------------------------------


def test_main_is_exported_where_pyproject_expects_it():
    assert cli_package.main is main and callable(build_parser)


def test_every_command_group_is_found_by_name_and_listed_in_help(capsys):
    assert main_module.command_modules() == [f"cmd_{name}" for name in GROUPS]
    out = ok(capsys, "--help")
    for name in GROUPS:
        assert f"\n    {name} " in out


def test_a_new_group_needs_one_file_and_nothing_else(tmp_path, capsys, monkeypatch):
    """Drop ``cmd_<name>.py`` next to the others: it is registered without touching main.py."""
    extra = tmp_path / "extra"
    extra.mkdir()
    (extra / "cmd_hello.py").write_text(
        "from medivote.cli.common import add_command, add_group, out\n"
        "def _greet(args):\n"
        "    out('hello ' + args.name)\n"
        "    return 0\n"
        "def register(subparsers):\n"
        "    commands = add_group(subparsers, 'hello', 'a group added by a test')\n"
        "    add_command(commands, 'greet', _greet, 'say hello', writes='nothing.', refuses='nothing.').add_argument('name')\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(cli_package, "__path__", [*cli_package.__path__, str(extra)])
    monkeypatch.setattr(cli_package, "cmd_hello", None, raising=False)
    monkeypatch.setitem(sys.modules, "medivote.cli.cmd_hello", None)
    monkeypatch.delitem(sys.modules, "medivote.cli.cmd_hello")
    assert "cmd_hello" in main_module.command_modules()
    assert ok(capsys, "hello", "greet", "world") == "hello world\n"
    assert "a group added by a test" in ok(capsys, "--help")


def test_help_and_version_exit_zero(capsys):
    assert ok(capsys, "--version").startswith("medivote 2.")
    for argv in (["--help"], ["keys", "--help"], ["keys", "new", "--help"], ["backup", "restore", "--help"]):
        assert ok(capsys, *argv).startswith("usage: medivote")


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["no-such-group"],
        ["keys"],
        ["keys", "no-such-command"],
        ["keys", "new"],
        ["keys", "new", "--kind", "emperor", "--out", "x"],
        ["tally", "run", "--rule", "plurality", "--candidates", "a,b", "--ballots", "x", "--allow-unseeded"],
        ["genesis", "init", "--chain-id", "c", "--out", "x"],
        ["store", "verify", "somewhere"],
        ["store", "show", "d", "--genesis", "g", "--height", "three"],
    ],
)
def test_a_wrong_command_line_is_one_line_on_stderr_and_exit_status_2(capsys, argv):
    out, err = fails(capsys, *argv, code=2)
    assert out == "" and err.count("\n") == 1 and "--help" in err


def test_there_is_no_password_option_anywhere(capsys, tmp_path):
    """A password on the command line would show up in the process list."""
    for flag in ("--password", "--passphrase", "--key", "--backup-key", "--share", "--pass", "--password-fil"):
        out, err = fails(capsys, "keys", "new", "--kind", "node", "--out", tmp_path / "k", flag, "hunter2", code=2)
        # The option does not exist (and is not taken for an abbreviation of --password-file),
        # and the value typed after it is not repeated in the error.
        assert "unrecognized arguments: " + flag in err and "hunter2" not in out + err
        out, err = fails(capsys, "keys", "new", "--kind", "node", "--out", tmp_path / "k", flag + "=hunter2", code=2)
        assert "hunter2" not in out + err
    out, err = fails(capsys, "keys", "show", tmp_path / "k", "hunter2", "hunter3", code=2, match="2 values not shown")
    assert "hunter" not in out + err
    assert not (tmp_path / "k").exists()

    def options(parser):
        for action in parser._actions:
            yield from action.option_strings
            if hasattr(action, "choices") and isinstance(action.choices, dict):
                for child in action.choices.values():
                    yield from options(child)

    names = set(options(build_parser()))
    assert "--password-file" in names and "--key-file" in names
    assert not names & {"--password", "--passphrase", "--key", "--backup-key", "--share", "--secret", "--seed-hex"}


def test_a_failed_check_is_exit_status_1_and_one_line(capsys, tmp_path):
    out, err = fails(capsys, "keys", "show", tmp_path / "missing.json", code=1, match="could not read key file")
    assert out == ""


def test_debug_shows_the_traceback_instead(capsys, tmp_path):
    with pytest.raises(StorageError):
        main(["--debug", "keys", "show", str(tmp_path / "missing.json")])


def test_an_unexpected_exception_is_reported_without_its_message(capsys, monkeypatch, tmp_path):
    """A bug must not become a traceback, and its message (which could quote input) is not shown."""

    def boom(path):
        raise RuntimeError("secret-looking detail 0123456789abcdef")

    monkeypatch.setattr(keystore, "load_keyfile", boom)
    out, err = fails(capsys, "keys", "show", tmp_path / "k", code=1, match="internal error (RuntimeError)")
    assert "secret-looking" not in err + out
    with pytest.raises(RuntimeError):
        main(["--debug", "keys", "show", str(tmp_path / "k")])


def test_interrupt_and_os_errors_are_one_line(capsys, monkeypatch, tmp_path):
    def interrupt(path):
        raise KeyboardInterrupt

    monkeypatch.setattr(keystore, "load_keyfile", interrupt)
    fails(capsys, "keys", "show", tmp_path / "k", code=1, match="interrupted")

    def denied(path):
        raise PermissionError(13, "Permission denied", str(tmp_path / "k"))

    monkeypatch.setattr(keystore, "load_keyfile", denied)
    fails(capsys, "keys", "show", tmp_path / "k", code=1, match="Permission denied")


def test_main_reads_sys_argv_by_default(capsys, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["medivote", "tally", "rules"])
    assert main() == 0
    assert capsys.readouterr().out.startswith("condorcet_irv")


# -- output that cannot be forged --------------------------------------------


@pytest.mark.parametrize(
    "hostile, shown",
    [
        ("plain text, ünïcode ✓", "plain text, ünïcode ✓"),
        ("two\nlines", "two\\x0alines"),
        ("\x1b[2J\x1b[31mred", "\\x1b[2J\\x1b[31mred"),
        ("back\\slash", "back\\x5cslash"),
        ("bell\x07 nul\x00", "bell\\x07 nul\\x00"),
        ("rtl‮override", "rtl\\u202eoverride"),
        ("\U000e0041tag", "\\U000e0041tag"),
        ("lone\ud800", "lone\\ud800"),
    ],
)
def test_safe_text_escapes_everything_that_is_not_printable(hostile, shown):
    assert common.safe_text(hostile) == shown
    assert common.one_line(hostile).count("\n") == 0


def test_error_lines_stay_one_line_whatever_the_message(capsys, monkeypatch, tmp_path):
    def hostile(path):
        raise StorageError("first line\nmedivote: error: forged second line\x1b[2K")

    monkeypatch.setattr(keystore, "load_keyfile", hostile)
    out, err = fails(capsys, "keys", "show", tmp_path / "k", code=1)
    assert err.count("\n") == 1 and "\x1b" not in err


def test_json_output_is_ascii_and_stable(capsys):
    first = ok(capsys, "tally", "rules", "--json")
    assert first == ok(capsys, "tally", "rules", "--json") and first.isascii()
    assert [row["rule"] for row in json.loads(first)["rules"]][0] == "condorcet_irv"


# -- passwords ---------------------------------------------------------------


def test_password_from_a_file_takes_the_first_line_only(tmp_path):
    for content in (PASSWORD, PASSWORD + "\n", PASSWORD + "\r\n", PASSWORD + "\n\n  \n"):
        path = password_file(tmp_path)
        path.write_bytes(content.encode())
        assert common.read_password(str(path), "Password") == PASSWORD
    path.write_bytes((" " + PASSWORD + " \n").encode())
    assert common.read_password(str(path), "Password") == " " + PASSWORD + " "  # spaces are part of a password


@pytest.mark.parametrize(
    "content, match",
    [(b"", "is empty"), (b"\n", "is empty"), (b"one\ntwo\n", "exactly one line"), (b"\xff\xfe", "not UTF-8"), (b"x" * 5000, "larger than")],
)
def test_a_bad_password_file_is_refused_without_quoting_it(tmp_path, capsys, content, match):
    path = password_file(tmp_path)
    path.write_bytes(content)
    with pytest.raises(common.CliError, match=match) as caught:
        common.read_password(str(path), "Password")
    assert "two" not in str(caught.value) and "xxxx" not in str(caught.value)


def test_a_password_file_that_is_missing_or_not_a_file_is_refused(tmp_path):
    with pytest.raises(common.CliError, match="could not read password file"):
        common.read_password(str(tmp_path / "nope"), "Password")
    with pytest.raises(common.CliError, match="could not read password file|not a regular file"):
        common.read_password(str(tmp_path), "Password")


def test_a_password_file_others_can_read_draws_a_warning(tmp_path, capsys):
    path = password_file(tmp_path)
    path.chmod(0o644)
    assert common.read_password(str(path), "Password") == PASSWORD
    err = capsys.readouterr().err
    assert "can be read by other users" in err and PASSWORD not in err
    path.chmod(0o600)
    common.read_password(str(path), "Password")
    assert capsys.readouterr().err == ""


def test_a_password_prompt_does_not_echo_and_a_new_password_is_asked_twice(prompts):
    prompts.will_answer(PASSWORD)
    assert common.read_password(None, "Password for x") == PASSWORD
    assert prompts.asked == ["Password for x: "]
    prompts.will_answer(PASSWORD, PASSWORD)
    assert common.read_password(None, "New password", new=True) == PASSWORD
    prompts.will_answer(PASSWORD, OTHER_PASSWORD)
    with pytest.raises(common.CliError, match="not the same") as caught:
        common.read_password(None, "New password", new=True)
    no_secret_in(str(caught.value), PASSWORD, OTHER_PASSWORD)
    prompts.will_answer("")
    with pytest.raises(common.CliError, match="must not be empty"):
        common.read_password(None, "Password")
    prompts.will_answer(EOFError())
    with pytest.raises(common.CliError, match="standard input is closed"):
        common.read_password(None, "Password")


def test_an_environment_variable_is_read_only_when_an_option_names_it(monkeypatch, capsys, prompts):
    monkeypatch.setenv(PASSWORD_VAR, PASSWORD)
    assert common.read_password(None, "Password", env_var=PASSWORD_VAR) == PASSWORD
    err = capsys.readouterr().err
    assert "tests and automation only" in err and PASSWORD not in err
    assert "tests and automation harnesses only" in " ".join(common.__doc__.split())
    # Not named: the variable is in the environment and is not looked at; the prompt is used.
    prompts.will_answer(OTHER_PASSWORD)
    assert common.read_password(None, "Password") == OTHER_PASSWORD
    assert prompts.asked == ["Password: "]


def test_a_variable_left_in_the_environment_never_becomes_a_password(monkeypatch, capsys, tmp_path, prompts):
    """The danger of an implicit variable: a key silently encrypted under a leftover test password."""
    for name in (PASSWORD_VAR, NEW_PASSWORD_VAR, "MEDIVOTE_PASSWORD", "PASSWORD"):
        monkeypatch.setenv(name, OTHER_PASSWORD)
    prompts.will_answer(PASSWORD, PASSWORD)
    path = tmp_path / "k.json"
    out = ok(capsys, "keys", "new", "--kind", "node", "--out", path)
    assert len(prompts.asked) == 2
    assert secret_in_keyfile(path, PASSWORD)
    with pytest.raises(CryptoError):
        secret_in_keyfile(path, OTHER_PASSWORD)
    no_secret_in(out, PASSWORD, OTHER_PASSWORD)


def test_an_unset_or_empty_variable_is_refused_without_repeating_what_was_typed(monkeypatch, capsys, tmp_path):
    """Somebody who typed the password where the variable's name belongs must not read it back."""
    typed = "hunter2-typed-where-the-name-belongs"
    out, err = fails(capsys, "keys", "new", "--kind", "node", "--out", tmp_path / "k", "--password-env", typed, code=1)
    assert "not set or is empty" in err and typed not in out + err
    monkeypatch.setenv(PASSWORD_VAR, "")
    fails(capsys, "keys", "new", "--kind", "node", "--out", tmp_path / "k", "--password-env", PASSWORD_VAR, code=1, match="not set or is empty")
    assert not (tmp_path / "k").exists()


def test_a_file_and_a_variable_together_are_a_usage_error(monkeypatch, capsys, tmp_path):
    monkeypatch.setenv(PASSWORD_VAR, OTHER_PASSWORD)
    pw = password_file(tmp_path)
    out, err = fails(
        capsys, "keys", "new", "--kind", "node", "--out", tmp_path / "k", "--password-file", pw, "--password-env", PASSWORD_VAR,
        code=2, match="not allowed with argument",
    )
    no_secret_in(out + err, PASSWORD, OTHER_PASSWORD)
    assert not (tmp_path / "k").exists()
    with pytest.raises(common.UsageError, match="not both"):
        common.read_password(str(pw), "Password", env_var=PASSWORD_VAR)


def test_password_options_come_in_pairs_and_only_for_passwords():
    parser = argparse.ArgumentParser()
    common.add_password_option(parser, "--signer-password-file", "the signer's password")
    args = parser.parse_args([])
    assert args.signer_password_file is None and args.signer_password_env is None
    for bad in ("--password", "--secret-file", "password-file", "--key"):
        with pytest.raises(ValueError):
            common.add_password_option(argparse.ArgumentParser(), bad)


# -- key file helpers --------------------------------------------------------


def test_key_files_are_written_with_the_keystore_default_cost(tmp_path, monkeypatch):
    monkeypatch.undo()  # the real cost, once
    assert common.SCRYPT_N == keystore.DEFAULT_SCRYPT_N
    path = tmp_path / "k.json"
    public = common.write_key_file(str(path), bytes(range(32)), PASSWORD, "node")
    obj = keystore.load_keyfile(path)
    assert obj["n"] == keystore.DEFAULT_SCRYPT_N and obj["public"] == public and mode_of(path) == 0o600


def test_open_key_file_checks_kind_password_and_public_label(tmp_path):
    path = tmp_path / "k.json"
    secret = bytes(range(1, 33))
    public = common.write_key_file(str(path), secret, PASSWORD, "validator")
    assert common.open_key_file(str(path), PASSWORD, ("validator",)) == ("validator", secret, public)
    assert common.load_signing_key(str(path), PASSWORD).public_key.hex() == public
    with pytest.raises(CryptoError, match="wrong password"):
        common.open_key_file(str(path), OTHER_PASSWORD, ("validator",))
    with pytest.raises(CryptoError, match="expected admin or node"):
        common.open_key_file(str(path), PASSWORD, ("admin", "node"))
    with pytest.raises(CryptoError, match="not signing keys"):
        common.load_signing_key(str(path), PASSWORD, ("voter",))
    # A file whose label names another key: authentic under the password, and still refused.
    other = tmp_path / "other.json"
    lying = keystore.encrypt_key(secret, PASSWORD, kind="validator", public="ab" * 32, scrypt_n=2**10)
    keystore.save_keyfile(other, lying)
    with pytest.raises(CryptoError, match="does not belong to the secret key"):
        common.open_key_file(str(other), PASSWORD, ("validator",))
    # A secret that is no key of its kind.
    runt = tmp_path / "runt.json"
    keystore.save_keyfile(runt, keystore.encrypt_key(b"only-12-byte", PASSWORD, kind="validator", scrypt_n=2**10))
    with pytest.raises(CryptoError, match="does not hold a valid validator key") as caught:
        common.open_key_file(str(runt), PASSWORD, ("validator",))
    no_secret_in(str(caught.value), b"only-12-byte")


def test_public_keys_on_the_command_line_are_strict_hex(tmp_path):
    good = "11" * 32
    assert common.parse_public_key(good) == bytes.fromhex(good)
    for bad in ("", "11" * 31, "11" * 33, "AA" * 32, "zz" * 32, " " + good, str(tmp_path / "key.json")):
        with pytest.raises(common.UsageError):
            common.parse_public_key(bad)
    with pytest.raises(common.UsageError, match="small-order"):
        common.parse_public_key("01" + "00" * 31)  # the identity: anyone can sign for it
    assert common.UsageError("x").code == 2 and common.CliError("x").code == 1


def test_public_of_knows_every_kind_and_refuses_the_rest():
    seed = bytes(range(32))
    assert {common.public_of(kind, seed) for kind in common.ED25519_KINDS} == {common.SigningKey(seed).public_key.hex()}
    assert len({common.public_of(kind, seed) for kind in common.SECP256K1_KINDS}) == 1
    assert len(common.public_of("voter", seed)) == 66 and common.public_of("backup", seed) == common.backup_key_id(seed)
    assert set(common.KEY_KINDS) == set(common.ED25519_KINDS) | set(common.SECP256K1_KINDS)
    for kind, secret in (("backup", seed[:16]), ("validator", seed[:31]), ("voter", bytes(32)), ("emperor", seed)):
        with pytest.raises(CryptoError) as caught:
            common.public_of(kind, secret)
        no_secret_in(str(caught.value), seed[:16])
    assert common.backup_key_id(seed) != common.backup_key_id(bytes(32)) and len(common.backup_key_id(seed)) == 16
    assert seed.hex()[:16] not in common.backup_key_id(seed)
