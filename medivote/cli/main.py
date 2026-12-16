"""``medivote <group> <command>``: the entry point and the place command groups plug in.

Every module ``medivote/cli/cmd_<name>.py`` is a command group.  It exports
one function, ``register(subparsers)``, which receives the top-level
subparsers object and adds the group and its commands to it (see
``medivote/cli/__init__.py`` for a complete example).  :func:`command_modules`
finds the modules by name and :func:`build_parser` calls each ``register``,
so adding a group means adding one file and nothing else.

Exit status: 0 success, 1 a check failed or the command could not do what
was asked, 2 the command line is wrong.  An error is one line on standard
error.  ``--debug`` (before the group name) shows the Python traceback
instead; it is for developers, and a traceback can quote file content.
"""

from __future__ import annotations

import argparse
import importlib
import pkgutil
import sys
from typing import Sequence

from .. import __version__
from ..errors import MediVoteError
from .common import (
    EXIT_FAILED,
    EXIT_OK,
    EXIT_USAGE,
    PASSWORD_SOURCES,
    PROG,
    CliError,
    Parser,
    Subparsers,
    one_line,
)

_GROUP_PREFIX = "cmd_"

_EPILOG = (
    "'medivote GROUP --help' lists a group's commands; 'medivote GROUP COMMAND --help' says what "
    "a command does, what it writes and what it refuses to do.\n"
    "\n"
    f"Passwords come from {PASSWORD_SOURCES}.  Backup keys and key shares are read from files or "
    "prompts.  No secret is ever printed.\n"
    "\n"
    "Exit status: 0 success, 1 a check failed or it could not be done, 2 usage error.  An error is "
    "one line on standard error; --debug (before GROUP) shows the Python traceback instead."
)


def command_modules() -> list[str]:
    """The names of the command group modules in this package, sorted."""
    package = importlib.import_module(__package__ or "medivote.cli")
    return sorted(
        info.name for info in pkgutil.iter_modules(package.__path__) if info.name.startswith(_GROUP_PREFIX)
    )


def build_parser() -> argparse.ArgumentParser:
    """The complete parser, with every command group registered."""
    parser = Parser(
        prog=PROG,
        description="MediVote: a verifiable, anonymous, ranked-choice voting blockchain.",
        epilog=_EPILOG,
    )
    parser.add_argument("--version", action="version", version=f"{PROG} {__version__}")
    parser.add_argument(
        "--debug", action="store_true", help="on an error, show the Python traceback (for developers)"
    )
    subparsers: Subparsers = parser.add_subparsers(dest="group", metavar="GROUP", required=True)
    for name in command_modules():
        module = importlib.import_module(f"{__package__}.{name}")
        register = getattr(module, "register", None)
        if not callable(register):
            raise CliError(f"internal error: {module.__name__} is a command group without a register(subparsers) function")
        register(subparsers)
    return parser


def _fail(message: object, code: int = EXIT_FAILED) -> int:
    sys.stderr.write(f"{PROG}: error: {one_line(message)}\n")
    return code


def main(argv: Sequence[str] | None = None) -> int:
    """Run one command and return its exit status.  Never raises for a failed command.

    ``argv`` is the argument list without the program name (default:
    ``sys.argv[1:]``).  With ``--debug`` an unexpected exception, and the
    cause of a reported one, propagate with their traceback.
    """
    arguments = list(sys.argv[1:] if argv is None else argv)
    debug = False
    try:
        args = build_parser().parse_args(arguments)
        debug = bool(args.debug)
        status = args.func(args)
        sys.stdout.flush()
        return EXIT_OK if status is None else int(status)
    except SystemExit as exc:  # argparse: --help, --version (0) or a usage error (2)
        code = exc.code
        if code is None:
            return EXIT_OK
        return code if isinstance(code, int) else EXIT_USAGE
    except CliError as exc:
        if debug:
            raise
        return _fail(exc, exc.code)
    except MediVoteError as exc:
        if debug:
            raise
        return _fail(exc)
    except BrokenPipeError:
        return EXIT_FAILED
    except OSError as exc:
        if debug:
            raise
        return _fail(f"{exc.strerror or type(exc).__name__}" + (f": {exc.filename!r}" if exc.filename else ""))
    except KeyboardInterrupt:
        return _fail("interrupted")
    except Exception as exc:  # a bug: say so without guessing what the message may contain
        if debug:
            raise
        return _fail(f"internal error ({type(exc).__name__}); run with --debug for the traceback")
