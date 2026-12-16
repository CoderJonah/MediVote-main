"""What every command group shares: exit codes, output, passwords and key files.

A command group is a module ``medivote/cli/cmd_<name>.py`` with one function,
``register(subparsers)``, which adds its commands to the top-level parser
(use :func:`add_group` and :func:`add_command`).  ``medivote.cli.main`` finds
every such module by name, so a new group needs no change anywhere else.

Rules the helpers here enforce, and every command must keep
-----------------------------------------------------------
* **Secrets never travel in arguments and never reach the output.**  The
  arguments of a process show up in process lists and shell histories, so a
  password, a backup key or a key share is read from a prompt (``getpass``,
  which does not echo) or from a file, never from an option value.  Nothing
  here returns a secret inside an error message: when secret input cannot
  be parsed the error says *that* it could not, never what it was.
* **Exit codes:** :data:`EXIT_OK` (0) success, :data:`EXIT_FAILED` (1) a
  check failed or something could not be done, :data:`EXIT_USAGE` (2) the
  command line itself is wrong.  A command reports failure by raising
  :class:`CliError` (or any ``MediVoteError``); ``main`` turns it into one
  line on standard error.
* **Text from files is not trusted.**  Names and labels read from key
  files, genesis documents and archives are printed through
  :func:`safe_text`, so a crafted file cannot send escape sequences to the
  operator's terminal or fake extra lines of output.  JSON output is always
  ASCII with control characters escaped.

Passwords
---------
A password comes from exactly one of three places, and every command's
``--help`` names them:

* by default a prompt that does not echo (``getpass``); a new password is
  asked for twice.  Where echo cannot be switched off (no terminal) the
  prompt is refused instead of reading standard input in the clear;
* ``--password-file FILE``: the first line of FILE, without its line ending.
  FILE may be a pipe (``/dev/stdin``, ``/dev/fd/3``, a shell's ``<(...)``),
  which is how a password is handed over on a file descriptor;
* ``--password-env VAR``: the environment variable *named* VAR.  **For tests
  and automation harnesses only**: the environment of a process can be read
  by other processes of the same user and is inherited by every child
  process.  Each use prints a warning on standard error.  No variable is
  ever read unless an option names it, so a variable left behind in a shell
  cannot silently become the password of a new key.

There is no ``--password`` option and there must never be one.  A command
gets the options from :func:`add_password_option` and the password from
:func:`password_from_args`.

Documenting a command
---------------------
:func:`add_command` wants to be told what the command writes and what it
refuses to do, and puts both into its ``--help``.  A command with
machine-readable output passes ``json_keys`` (key -> meaning): that adds
``--json``, lists the keys in the help text, and is the contract the tests
compare the real output against.
"""

from __future__ import annotations

import argparse
import errno
import getpass
import json
import os
import re
import secrets
import stat
import sys
import textwrap
import warnings
from typing import TYPE_CHECKING, Any, Callable, Iterable, Mapping, Sequence

from ..chain.genesis import Genesis
from ..codec import from_hex, tagged_hash
from ..crypto import keystore
from ..crypto.group import base_mul, scalar_from_bytes
from ..crypto.sigs import PUBLIC_KEY_BYTES, SigningKey, is_weak_public_key
from ..errors import CryptoError, EncodingError, MediVoteError, StorageError

if TYPE_CHECKING:
    Subparsers = argparse._SubParsersAction[Any]
else:  # the class is private to argparse; at run time the name is only documentation
    Subparsers = Any

Handler = Callable[[argparse.Namespace], int]

PROG = "medivote"
EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2

#: Where a password may come from; shown in the help of every password option.
PASSWORD_SOURCES = (
    "a prompt that does not echo (the default), the first line of the file named by a "
    "--...password-file option, or (tests and automation only) the environment variable "
    "named by a --...password-env option; never an argument"
)

MAX_PASSWORD_FILE_BYTES = 4096
MAX_SECRET_FILE_BYTES = 64 * 1024

#: The scrypt cost of every key file this command line writes.
SCRYPT_N = keystore.DEFAULT_SCRYPT_N

#: Key kinds that hold an Ed25519 seed (32 bytes; the public key is 32 bytes).
ED25519_KINDS: tuple[str, ...] = ("validator", "admin", "registrar", "trustee-sign", "node")
#: Key kinds that hold a secp256k1 scalar (32 bytes big endian; the public key is a 33-byte point).
SECP256K1_KINDS: tuple[str, ...] = ("trustee-transport", "voter")
#: The kind of a key file holding the symmetric backup key.
BACKUP_KIND = "backup"
KEY_KINDS: tuple[str, ...] = (
    "validator",
    "admin",
    "registrar",
    "trustee-sign",
    "trustee-transport",
    "voter",
    "node",
)

_TAG_BACKUP_KEY_ID = "medivote/cli/backup-key-id"
BACKUP_KEY_BYTES = 32
BACKUP_KEY_ID_BYTES = 8


class CliError(Exception):
    """A command failed.  ``code`` is the exit status; the message is shown as one line."""

    def __init__(self, message: str, code: int = EXIT_FAILED) -> None:
        super().__init__(message)
        self.code = code


class UsageError(CliError):
    """The command line is wrong in a way argparse could not see (exit status 2)."""

    def __init__(self, message: str) -> None:
        super().__init__(message, EXIT_USAGE)


_UNRECOGNIZED = "unrecognized arguments: "
#: The shape of every option name this command line has.  Only a token of this shape is repeated
#: in a usage error: a value that begins with "-" (many generated passwords do) is not a name.
_OPTION_NAME = re.compile(r"--[a-z][a-z0-9]*(?:-[a-z0-9]+)*")


class HelpFormatter(argparse.HelpFormatter):
    """Help text in which a line break in a description or epilog is kept.

    argparse joins a description into one paragraph.  Here every line is
    wrapped by itself, an empty line stays empty, and a line that starts
    with spaces keeps its indentation (with a hanging indent), so "Writes:",
    "Refuses:" and the list of JSON keys each stand where the eye finds them.
    """

    def _fill_text(self, text: str, width: int, indent: str) -> str:
        filled: list[str] = []
        for line in text.split("\n"):
            body = line.lstrip(" ")
            lead = indent + line[: len(line) - len(body)]
            if not body:
                filled.append("")
                continue
            filled.append(
                textwrap.fill(
                    " ".join(body.split()),
                    max(width, len(lead) + 20),
                    initial_indent=lead,
                    subsequent_indent=lead + ("    " if len(lead) > len(indent) else ""),
                    break_on_hyphens=False,  # never "--work-" at the end of a line and "dir" on the next
                    break_long_words=False,
                )
            )
        return "\n".join(filled)


class Parser(argparse.ArgumentParser):
    """An ``ArgumentParser`` that is strict about option names and quiet about stray values.

    * Options cannot be abbreviated.  With argparse's default, ``--password
      VALUE`` would be read as ``--password-file VALUE``: an option that
      does not exist would be accepted, with a secret as its value.
    * A usage error is one line on standard error, exit status 2.
    * Of arguments that were not recognised only the option names are
      repeated, never the values: somebody who typed ``--password SECRET``
      must not find the secret again in the error message and in whatever
      log collects it.  A name is a token shaped like this command line's
      options (``--lower-case-words``); anything else that starts with a
      dash, such as the password ``-s3cret``, is a value.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs["allow_abbrev"] = False
        kwargs.setdefault("formatter_class", HelpFormatter)
        super().__init__(*args, **kwargs)

    def error(self, message: str) -> Any:
        if message.startswith(_UNRECOGNIZED):
            tokens = message[len(_UNRECOGNIZED) :].split()
            names = [
                name for name in (token.split("=", 1)[0] for token in tokens) if _OPTION_NAME.fullmatch(name)
            ]
            hidden = len(tokens) - len(names)
            parts = [" ".join(names)] if names else []
            if hidden:
                parts.append(f"({hidden} value{'s' if hidden != 1 else ''} not shown)")
            message = _UNRECOGNIZED + " ".join(parts)
        self.exit(EXIT_USAGE, f"{PROG}: error: {one_line(message)} (see '{self.prog} --help')\n")


# -- output ------------------------------------------------------------------


def safe_text(value: object, *, escape_backslash: bool = True) -> str:
    """``value`` as text that is safe to print: every non-printable character escaped.

    Printable ASCII and printable Unicode pass; control characters, line
    breaks, escape sequences, lone surrogates and the backslash itself come
    out as ``\\xNN`` / ``\\uNNNN`` escapes, so the result is always one line
    and two different values never print alike.  ``escape_backslash=False``
    leaves backslashes alone (for text that was already escaped once).
    """
    text = value if isinstance(value, str) else str(value)
    out: list[str] = []
    for char in text:
        if (char == "\\" and escape_backslash) or not char.isprintable():
            code = ord(char)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}")
        else:
            out.append(char)
    return "".join(out)


def one_line(message: object) -> str:
    """An error message squeezed onto one line, with anything unprintable escaped.

    Backslashes are kept as they are: messages are built from values that
    went through :func:`safe_text` or ``repr`` already.
    """
    return safe_text(" ".join(str(message).split()), escape_backslash=False)


def out(line: str = "") -> None:
    """Write one line to standard output."""
    sys.stdout.write(line + "\n")


def warn(message: str) -> None:
    """Write one warning line to standard error."""
    sys.stderr.write(f"{PROG}: warning: {one_line(message)}\n")


def emit_json(obj: Any) -> None:
    """Write ``obj`` to standard output as stable, ASCII-only JSON (sorted keys, two-space indent)."""
    sys.stdout.write(json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n")


def emit(args: argparse.Namespace, obj: dict[str, Any], lines: Iterable[str]) -> None:
    """Write ``obj`` as JSON if the command was given ``--json``, otherwise the text ``lines``."""
    if getattr(args, "json", False):
        emit_json(obj)
    else:
        for line in lines:
            out(line)


# -- writing files -----------------------------------------------------------

#: ``os.link`` errors that mean "this file system has no hard links", not "the name is taken".
_NO_HARD_LINKS = (errno.EPERM, errno.EOPNOTSUPP, errno.ENOSYS, errno.EXDEV, errno.EMLINK)


def write_new_file(path: str, data: bytes, mode: int = 0o644) -> None:
    """Create the file ``path`` holding ``data``; never replace or write through what is there.

    The name is claimed with an exclusive create, not with a check followed
    by a write: if anything exists at ``path`` at the moment of creation (a
    file another process made a moment ago, a symbolic link, dangling or
    not) ``CliError`` is raised and that thing is left exactly as it was.
    The bytes go to a temporary file in the same directory first and are
    fsynced, so ``path`` appears complete or not at all, and the temporary
    file is removed whatever goes wrong (an interrupt included).
    """
    directory = os.path.dirname(path) or "."
    temporary = os.path.join(directory, f".{os.path.basename(path)}.{secrets.token_hex(8)}.tmp")
    created = False
    try:
        # O_EXCL: the temporary name is new, so nothing planted at it is opened or followed.
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
        created = True
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view) :]
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.link(temporary, path)  # atomic, and fails if the name exists: it never replaces
        except FileExistsError:
            raise
        except OSError as exc:
            if exc.errno not in _NO_HARD_LINKS:
                raise
            # No hard links here: claim the name itself exclusively and fill it.
            _create_exclusively(path, data, mode)
        try:
            dir_fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass  # the file is in place and complete; some file systems cannot sync a directory
    except FileExistsError:
        raise CliError(f"{path!r} already exists; refusing to overwrite it") from None
    except OSError as exc:
        raise CliError(f"could not write {path!r}: {exc.strerror or type(exc).__name__}") from None
    finally:
        if created:
            try:
                os.unlink(temporary)
            except OSError:
                pass


def _create_exclusively(path: str, data: bytes, mode: int) -> None:
    """``write_new_file`` without hard links: exclusive create of ``path`` itself, removed again on failure."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
    try:
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view) :]
            os.fsync(fd)
        finally:
            os.close(fd)
    except BaseException:
        try:
            os.unlink(path)  # ours: it was created just above, exclusively
        except OSError:
            pass
        raise


# -- building parsers --------------------------------------------------------


def add_group(subparsers: Subparsers, name: str, summary: str, description: str = "") -> Subparsers:
    """Add the command group ``name`` and return the object its commands are added to."""
    group = subparsers.add_parser(name, help=summary, description=description or summary)
    commands: Subparsers = group.add_subparsers(dest="command", metavar="COMMAND", required=True)
    return commands


JSON_NOTE = (
    "With --json standard output is one JSON object (sorted keys, ASCII only, two-space indent) "
    "with exactly these keys, whatever the input; text output is for people and may gain lines."
)


def add_command(
    commands: Subparsers,
    name: str,
    handler: Handler,
    summary: str,
    description: str = "",
    *,
    writes: str,
    refuses: str,
    json_keys: Mapping[str, str] | None = None,
) -> argparse.ArgumentParser:
    """Add one command to a group; ``handler(args)`` returns the exit status.

    ``summary`` is the one line in the group's list.  ``description`` says
    what the command does (default: the summary), ``writes`` what it creates
    or changes on disk ("nothing" if so) and ``refuses`` what it will not
    do; all three are shown by ``--help``.  With ``json_keys`` (top-level
    key -> what it holds) the command gets ``--json`` and the help lists the
    keys; the handler then passes an object with exactly those keys to
    :func:`emit`.
    """
    for label, text in (("writes", writes), ("refuses", refuses)):
        if not text.strip():
            raise ValueError(f"command {name!r}: say what it {label} (or 'nothing')")
    parts = [description or summary, "", f"Writes: {writes}", "", f"Refuses: {refuses}"]
    if json_keys is not None:
        parts += ["", JSON_NOTE]
        parts += [f"  {key}: {meaning}" for key, meaning in sorted(json_keys.items())]
    parts += ["", "Exit status: 0 success, 1 a check failed or it could not be done, 2 usage error."]
    parser: argparse.ArgumentParser = commands.add_parser(name, help=summary, description="\n".join(parts))
    parser.set_defaults(func=handler, json_keys=None if json_keys is None else tuple(sorted(json_keys)))
    if json_keys is not None:
        parser.add_argument(
            "--json", action="store_true", help="print the result as one JSON object (keys above) instead of text"
        )
    return parser


_FILE_SUFFIX = "-file"
_ENV_SUFFIX = "-env"


def _password_dests(flag: str) -> tuple[str, str]:
    """The ``args`` attribute names behind a ``--...password-file`` flag and its ``-env`` twin."""
    if not (flag.startswith("--") and flag.endswith("password" + _FILE_SUFFIX)):
        raise ValueError(f"a password option is named --...password-file, not {flag!r}")
    stem = flag[2 : -len(_FILE_SUFFIX)].replace("-", "_")
    return stem + "_file", stem + "_env"


def add_password_option(
    parser: argparse.ArgumentParser,
    flag: str = "--password-file",
    what: str = "the key file's password",
) -> None:
    """Add the two options a password can come from besides the prompt.

    ``flag`` names the file option (``--password-file``, ``--new-password-file``, ...);
    its twin ends in ``-env``.  Only one of the two may be given.  There is
    deliberately no ``--password``: read the result with :func:`password_from_args`.
    """
    file_dest, env_dest = _password_dests(flag)
    env_flag = flag[: -len(_FILE_SUFFIX)] + _ENV_SUFFIX
    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        flag,
        dest=file_dest,
        metavar="FILE",
        default=None,
        help=f"read {what} from the first line of FILE, a file or a pipe such as /dev/stdin "
        "(default: ask at a prompt that does not echo; a password is never taken from an argument)",
    )
    group.add_argument(
        env_flag,
        dest=env_dest,
        metavar="VAR",
        default=None,
        help=f"read {what} from the environment variable named VAR; for tests and automation only "
        "(other processes of the same user can read the environment)",
    )


# -- reading secrets ---------------------------------------------------------


def secret_file_label(what: str, path: str, option: str | None) -> str:
    """How an error names a file that holds a secret.

    By its path, if something exists there.  If nothing does and ``option``
    is given, by the option that named it: an argument that names no file
    may be the secret itself, typed in the wrong place (a password after
    ``--password-file``, a key share where a share file belongs), and an
    error message must not repeat it.
    """
    if option is None or os.path.lexists(path):
        return f"{what} {path!r}"
    return f"{what} named by {option} (what was typed there is not repeated)"


def _read_small_file(path: str, limit: int, what: str, option: str | None = None) -> bytes:
    """A whole regular file or pipe of at most ``limit`` bytes.  Errors never quote the content."""
    label = secret_file_label(what, path, option)
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0))
    except OSError as exc:
        raise CliError(f"could not read {label}: {exc.strerror or type(exc).__name__}") from None
    try:
        info = os.fstat(fd)
        if stat.S_ISFIFO(info.st_mode):
            # A pipe (/dev/stdin, /dev/fd/N, a shell's <(...)): the secret never touches a disk.
            # It was opened without blocking so that a directory or device could be refused;
            # now wait for the writer like any reader of a pipe.
            os.set_blocking(fd, True)
        elif not stat.S_ISREG(info.st_mode):
            raise CliError(f"{label} is not a regular file or a pipe")
        elif info.st_size > limit:
            raise CliError(f"{label} is larger than {limit} bytes")
        elif info.st_mode & 0o077:
            warn(f"{label} can be read by other users (mode {stat.S_IMODE(info.st_mode):04o}); use chmod 600")
        chunks: list[bytes] = []
        remaining = limit + 1
        while remaining > 0:
            try:
                chunk = os.read(fd, remaining)
            except OSError as exc:
                raise CliError(f"could not read {label}: {exc.strerror or type(exc).__name__}") from None
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if len(data) > limit:
        raise CliError(f"{label} is larger than {limit} bytes")
    return data


def read_secret_line(
    path: str, what: str, limit: int = MAX_SECRET_FILE_BYTES, *, option: str | None = None
) -> str:
    """The first line of a file that holds a secret, without its line ending.

    Raises :class:`CliError` (never showing the content) if the file cannot
    be read, is not UTF-8, is empty, or has more than one non-empty line.
    ``option`` is the option or argument that named the file; see
    :func:`secret_file_label`.
    """
    data = _read_small_file(path, limit, what, option)
    label = secret_file_label(what, path, option)
    text: str | None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None:
        raise CliError(f"{label} is not UTF-8 text")
    first, _, rest = text.partition("\n")
    if first.endswith("\r"):
        first = first[:-1]
    if rest.strip():
        raise CliError(f"{label} must hold exactly one line")
    if not first:
        raise CliError(f"{label} is empty")
    return first


def prompt_secret(prompt: str) -> str:
    """Ask for a secret at a prompt that does not echo, or fail.

    Without a terminal whose echo can be switched off, ``getpass`` would
    read standard input anyway, echoing what is typed.  That fallback is
    refused before anything is read: the secret then has to come from a file
    (which may be a pipe, see :func:`read_secret_line`).

    The prompt goes to the terminal and usually names a file, so anything
    unprintable in it is escaped like in every other output.
    """
    prompt = safe_text(prompt, escape_backslash=False)
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt)
        except getpass.GetPassWarning:
            raise CliError(
                "there is no terminal to ask for a secret without echoing it; "
                "name a file (or a pipe such as /dev/stdin) with the option that reads it from a file"
            ) from None
        except EOFError:
            raise CliError("no input: a secret was asked for but standard input is closed") from None


def read_password(
    password_file: str | None,
    prompt: str,
    *,
    new: bool = False,
    env_var: str | None = None,
    option: str = "--password-file",
) -> str:
    """A password from ``password_file``, from the environment variable named ``env_var``, or a prompt.

    ``option`` is the option that named ``password_file`` (for error messages).

    At most one of the first two may be given.  ``new=True`` asks twice at a
    prompt and refuses two different answers.  The empty password is
    refused.  No environment variable is read unless ``env_var`` names it,
    and an error never repeats that name: somebody who typed the password
    itself where the variable's name belongs must not read it again in a log.
    """
    if password_file is not None and env_var is not None:
        raise UsageError("give a password file or an environment variable, not both")
    if password_file is not None:
        return read_secret_line(password_file, "password file", MAX_PASSWORD_FILE_BYTES, option=option)
    if env_var is not None:
        from_env = os.environ.get(env_var, "")
        if not from_env:
            raise CliError("the environment variable named by the password option is not set or is empty")
        warn("taking a password from an environment variable, which is meant for tests and automation only")
        return from_env
    password = prompt_secret(f"{prompt}: ")
    if not password:
        raise CliError("the password must not be empty")
    if new and prompt_secret(f"{prompt} (again): ") != password:
        raise CliError("the two passwords are not the same")
    return password


def password_from_args(
    args: argparse.Namespace, prompt: str, *, flag: str = "--password-file", new: bool = False
) -> str:
    """The password for the option pair that :func:`add_password_option` added as ``flag``."""
    file_dest, env_dest = _password_dests(flag)
    return read_password(
        getattr(args, file_dest), prompt, new=new, env_var=getattr(args, env_dest), option=flag
    )


# -- key files ---------------------------------------------------------------


def backup_key_id(key: bytes) -> str:
    """A public identifier of a backup key: lets custodians check they rebuilt the right one.

    Sixteen hex digits of a tagged hash.  It is safe to show: the key is 32
    random bytes, so the identifier does not help anyone guess it.
    """
    return tagged_hash(_TAG_BACKUP_KEY_ID, key)[:BACKUP_KEY_ID_BYTES].hex()


def public_of(kind: str, secret: bytes) -> str:
    """The public label that belongs to ``secret`` in a key file of ``kind``.

    Raises :class:`CryptoError` if the secret is not a valid key of that kind.
    """
    if kind in ED25519_KINDS:
        return SigningKey(secret).public_key.hex()
    if kind in SECP256K1_KINDS:
        return base_mul(scalar_from_bytes(secret)).to_hex()
    if kind == BACKUP_KIND:
        if len(secret) != BACKUP_KEY_BYTES:
            raise CryptoError("a backup key is exactly 32 bytes")
        return backup_key_id(secret)
    raise CryptoError(f"unknown key kind {kind!r}")


def write_key_file(path: str, secret: bytes, password: str, kind: str, *, overwrite: bool = False) -> str:
    """Encrypt ``secret`` into the key file ``path`` (mode 0600) and return its public label.

    An existing file is refused unless ``overwrite`` is true.  Before
    anything is written the new object is decrypted again with the same
    password, so a file that could not be opened later is never left behind.
    """
    public = public_of(kind, secret)
    obj = keystore.encrypt_key(secret, password, kind=kind, public=public, scrypt_n=SCRYPT_N)
    if keystore.decrypt_key(obj, password, max_scrypt_n=max(SCRYPT_N, keystore.DEFAULT_MAX_DECRYPT_SCRYPT_N)) != (
        kind,
        secret,
    ):  # pragma: no cover - would be a bug in the keystore
        raise CliError("internal error: the new key file does not decrypt to the key")
    try:
        keystore.save_keyfile(path, obj, overwrite=overwrite)
    except StorageError as exc:
        raise StorageError(f"key file {path!r}: {exc}") from exc
    return public


def load_key_file(path: str, option: str | None = None) -> dict[str, Any]:
    """The (still encrypted) key object in ``path``; an error names the file.

    Raises ``StorageError`` for a missing, unreadable or malformed file.
    ``option`` is the option or argument that named the file; see
    :func:`secret_file_label`.
    """
    try:
        return keystore.load_keyfile(path)
    except StorageError as exc:
        error = StorageError(f"{secret_file_label('key file', path, option)}: {exc}")
        if option is not None and not os.path.lexists(path):
            # What was typed names no file and may be a secret: the cause carries it as the
            # file name of an OSError, and a --debug traceback would print that.
            raise error from None
        raise error from exc


def decrypt_key_file(path: str, obj: dict[str, Any], password: str) -> tuple[str, bytes]:
    """``(kind, secret)`` of a loaded key object; a wrong password is reported with the file's name.

    With several key files on one command line (a backup key and a signer),
    "wrong password" alone would not say which.  The message never contains
    the password.
    """
    try:
        return keystore.decrypt_key(obj, password)
    except CryptoError as exc:
        raise CryptoError(f"key file {path!r}: {exc}") from None


def checked_public(kind: str, secret: bytes, recorded: str, path: str) -> str:
    """The public label of a decrypted key, checked against the one the file records.

    An empty recorded label is accepted (older files have none).  Raises
    :class:`CryptoError` if the secret is not a valid key of ``kind`` or the
    recorded label belongs to another key.
    """
    try:
        public = public_of(kind, secret)
    except MediVoteError:
        raise CryptoError(f"{path!r} does not hold a valid {safe_text(kind)} key") from None
    if recorded and recorded != public:
        raise CryptoError(f"the public key recorded in {path!r} does not belong to the secret key inside it")
    return public


def open_key_file(
    path: str, password: str, kinds: Sequence[str], *, option: str | None = None
) -> tuple[str, bytes, str]:
    """Decrypt a key file and return ``(kind, secret, public)``, all authentic.

    ``option`` is the option or argument that named the file (see :func:`secret_file_label`).

    Raises ``StorageError`` for a missing or malformed file and
    :class:`CryptoError` for a wrong password or a modified file (which
    cannot be told apart), for a key of a kind not in ``kinds``, and for a
    file whose public label does not belong to the secret inside.
    """
    obj = load_key_file(path, option)
    kind, secret = decrypt_key_file(path, obj, password)
    if kind not in kinds:
        raise CryptoError(
            f"{path!r} holds a key of kind {kind!r}; expected {' or '.join(kinds)}"
        )
    return kind, secret, checked_public(kind, secret, obj["public"], path)


def load_signing_key(
    path: str, password: str, kinds: Sequence[str] = ED25519_KINDS, *, option: str | None = None
) -> SigningKey:
    """The Ed25519 key in an encrypted key file of one of ``kinds``."""
    for kind in kinds:
        if kind not in ED25519_KINDS:
            raise CryptoError(f"{kind} keys are not signing keys")
    _, secret, _ = open_key_file(path, password, kinds, option=option)
    return SigningKey(secret)


def parse_public_key(text: str, what: str = "public key") -> bytes:
    """A 32-byte Ed25519 public key given as 64 lower-case hex digits.

    Raises :class:`UsageError` for anything else, and for a key of small
    order (for which anyone can sign).
    """
    try:
        key = from_hex(text, PUBLIC_KEY_BYTES)
    except EncodingError:
        raise UsageError(f"{what} must be 64 lower-case hex digits, not {text!r}") from None
    if is_weak_public_key(key):
        raise UsageError(f"{what} {text} is a small-order point: anyone could sign for it")
    return key


def load_genesis(path: str) -> Genesis:
    """The genesis document in ``path``; ``CliError`` (exit status 1) if it is not one."""
    try:
        return Genesis.load(path)
    except MediVoteError as exc:
        raise CliError(f"{path!r} is not a genesis document: {exc}") from exc
