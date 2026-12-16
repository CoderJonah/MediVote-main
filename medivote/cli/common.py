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
In this order: the file named by the command's ``--password-file`` option
(first line, without its line ending), else, **for automated tests only**,
the environment variable :data:`TEST_PASSWORD_ENV` (``MEDIVOTE_TEST_PASSWORD``;
a new password for ``keys passwd`` comes from :data:`TEST_NEW_PASSWORD_ENV`),
else a prompt.  The environment of a process can be read by other processes
of the same user and is inherited by every child process: do not use the
variable outside a test harness.  Each use prints a warning on standard error.
A new password typed at a prompt is asked for twice.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import stat
import sys
from typing import TYPE_CHECKING, Any, Callable, Iterable, Sequence

from ..chain.genesis import Genesis
from ..codec import from_hex, tagged_hash
from ..crypto import keystore
from ..crypto.group import base_mul, scalar_from_bytes
from ..crypto.sigs import PUBLIC_KEY_BYTES, SigningKey, is_weak_public_key
from ..errors import CryptoError, EncodingError, MediVoteError

if TYPE_CHECKING:
    Subparsers = argparse._SubParsersAction[Any]
else:  # the class is private to argparse; at run time the name is only documentation
    Subparsers = Any

Handler = Callable[[argparse.Namespace], int]

PROG = "medivote"
EXIT_OK = 0
EXIT_FAILED = 1
EXIT_USAGE = 2

#: For automated tests only (see the module documentation).
TEST_PASSWORD_ENV = "MEDIVOTE_TEST_PASSWORD"
#: For automated tests only: the *new* password of ``keys passwd``.
TEST_NEW_PASSWORD_ENV = "MEDIVOTE_TEST_NEW_PASSWORD"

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


class Parser(argparse.ArgumentParser):
    """An ``ArgumentParser`` that is strict about option names and quiet about stray values.

    * Options cannot be abbreviated.  With argparse's default, ``--password
      VALUE`` would be read as ``--password-file VALUE``: an option that
      does not exist would be accepted, with a secret as its value.
    * A usage error is one line on standard error, exit status 2.
    * Of arguments that were not recognised only the option names are
      repeated, never the values: somebody who typed ``--password SECRET``
      must not find the secret again in the error message and in whatever
      log collects it.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs["allow_abbrev"] = False
        super().__init__(*args, **kwargs)

    def error(self, message: str) -> Any:
        if message.startswith(_UNRECOGNIZED):
            tokens = message[len(_UNRECOGNIZED) :].split()
            names = [token.split("=", 1)[0] for token in tokens if token.startswith("-")]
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


# -- building parsers --------------------------------------------------------


def add_group(subparsers: Subparsers, name: str, summary: str, description: str = "") -> Subparsers:
    """Add the command group ``name`` and return the object its commands are added to."""
    group = subparsers.add_parser(name, help=summary, description=description or summary)
    commands: Subparsers = group.add_subparsers(dest="command", metavar="COMMAND", required=True)
    return commands


def add_command(
    commands: Subparsers,
    name: str,
    handler: Handler,
    summary: str,
    description: str = "",
    *,
    json_output: bool = False,
) -> argparse.ArgumentParser:
    """Add one command to a group; ``handler(args)`` returns the exit status."""
    parser: argparse.ArgumentParser = commands.add_parser(
        name, help=summary, description=description or summary
    )
    parser.set_defaults(func=handler)
    if json_output:
        parser.add_argument("--json", action="store_true", help="print the result as JSON")
    return parser


def add_password_option(
    parser: argparse.ArgumentParser,
    flag: str = "--password-file",
    what: str = "the key file's password",
) -> None:
    """Add a ``--password-file``-style option.  There is deliberately no ``--password``."""
    parser.add_argument(
        flag,
        metavar="FILE",
        default=None,
        help=f"read {what} from the first line of FILE instead of asking for it",
    )


# -- reading secrets ---------------------------------------------------------


def _read_small_file(path: str, limit: int, what: str) -> bytes:
    """A whole regular file of at most ``limit`` bytes.  Errors never quote the content."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOCTTY", 0))
    except OSError as exc:
        raise CliError(f"could not read {what} {path!r}: {exc.strerror or exc}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise CliError(f"{what} {path!r} is not a regular file")
        if info.st_size > limit:
            raise CliError(f"{what} {path!r} is larger than {limit} bytes")
        if info.st_mode & 0o077:
            warn(f"{what} {path!r} can be read by other users (mode {stat.S_IMODE(info.st_mode):04o}); use chmod 600")
        chunks: list[bytes] = []
        remaining = limit + 1
        while remaining > 0:
            try:
                chunk = os.read(fd, remaining)
            except OSError as exc:
                raise CliError(f"could not read {what} {path!r}: {exc.strerror or exc}") from None
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(fd)
    data = b"".join(chunks)
    if len(data) > limit:
        raise CliError(f"{what} {path!r} is larger than {limit} bytes")
    return data


def read_secret_line(path: str, what: str, limit: int = MAX_SECRET_FILE_BYTES) -> str:
    """The first line of a file that holds a secret, without its line ending.

    Raises :class:`CliError` (never showing the content) if the file cannot
    be read, is not UTF-8, is empty, or has more than one non-empty line.
    """
    data = _read_small_file(path, limit, what)
    text: str | None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None:
        raise CliError(f"{what} {path!r} is not UTF-8 text")
    first, _, rest = text.partition("\n")
    if first.endswith("\r"):
        first = first[:-1]
    if rest.strip():
        raise CliError(f"{what} {path!r} must hold exactly one line")
    if not first:
        raise CliError(f"{what} {path!r} is empty")
    return first


def prompt_secret(prompt: str) -> str:
    """Ask for a secret at a prompt that does not echo."""
    try:
        return getpass.getpass(prompt)
    except EOFError:
        raise CliError("no input: a secret was asked for but standard input is closed") from None


def read_password(
    password_file: str | None,
    prompt: str,
    *,
    new: bool = False,
    env: str = TEST_PASSWORD_ENV,
) -> str:
    """A password from ``password_file``, the test environment variable, or a prompt.

    ``new=True`` asks twice at a prompt and refuses two different answers.
    The empty password is refused.
    """
    if password_file is not None:
        return read_secret_line(password_file, "password file", MAX_PASSWORD_FILE_BYTES)
    from_env = os.environ.get(env)
    if from_env:
        warn(f"taking a password from the environment variable {env}, which is meant for tests only")
        return from_env
    password = prompt_secret(f"{prompt}: ")
    if not password:
        raise CliError("the password must not be empty")
    if new and prompt_secret(f"{prompt} (again): ") != password:
        raise CliError("the two passwords are not the same")
    return password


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
    keystore.save_keyfile(path, obj, overwrite=overwrite)
    return public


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


def open_key_file(path: str, password: str, kinds: Sequence[str]) -> tuple[str, bytes, str]:
    """Decrypt a key file and return ``(kind, secret, public)``, all authentic.

    Raises ``StorageError`` for a missing or malformed file and
    :class:`CryptoError` for a wrong password or a modified file (which
    cannot be told apart), for a key of a kind not in ``kinds``, and for a
    file whose public label does not belong to the secret inside.
    """
    obj = keystore.load_keyfile(path)
    kind, secret = keystore.decrypt_key(obj, password)
    if kind not in kinds:
        raise CryptoError(
            f"{path!r} holds a key of kind {kind!r}; expected {' or '.join(kinds)}"
        )
    return kind, secret, checked_public(kind, secret, obj["public"], path)


def load_signing_key(path: str, password: str, kinds: Sequence[str] = ED25519_KINDS) -> SigningKey:
    """The Ed25519 key in an encrypted key file of one of ``kinds``."""
    for kind in kinds:
        if kind not in ED25519_KINDS:
            raise CryptoError(f"{kind} keys are not signing keys")
    _, secret, _ = open_key_file(path, password, kinds)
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
