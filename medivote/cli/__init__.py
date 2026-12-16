"""The ``medivote`` command line.

``main(argv)`` runs one command and returns its exit status; it is the
``medivote`` console script (``medivote.cli:main`` in pyproject.toml) and what
``python3 -m medivote.cli`` calls.

Adding a command group
----------------------
A command group is one module, ``medivote/cli/cmd_<name>.py``, with one
function, ``register(subparsers)``.  It receives the top-level subparsers
object and adds the group and its commands.  Nothing else has to change:
``medivote.cli.main.build_parser`` finds every ``cmd_*`` module in this
package by name and calls its ``register``.  The whole of a group::

    # medivote/cli/cmd_example.py
    import argparse

    from .common import EXIT_OK, CliError, Subparsers, add_command, add_group, add_password_option
    from .common import emit, load_genesis, load_key_file, load_signing_key, password_from_args


    def _show(args: argparse.Namespace) -> int:
        genesis = load_genesis(args.genesis)                       # CliError (exit 1) if it is not one
        load_key_file(args.key_file, "--key-file")                 # no such file: fails before the prompt
        password = password_from_args(args, f"Password for {args.key_file}")
        key = load_signing_key(args.key_file, password, ("node",), option="--key-file")
        # (never print or log key.seed; naming the option keeps a secret typed after it out of the error)
        if genesis.chain_id != args.chain_id:
            raise CliError("that genesis document is for another chain")   # one line on stderr, exit 1
        emit(args, {"node": key.public_key.hex()}, [f"node: {key.public_key.hex()}"])
        return EXIT_OK


    def register(subparsers: Subparsers) -> None:
        commands = add_group(subparsers, "example", "an example of a command group")
        show = add_command(
            commands, "show", _show, "show the public key of a node's key file",
            writes="the block store and the write-ahead log under DATA_DIR.",
            refuses="a data directory that belongs to another chain.",
            json_keys={"node": "the node's public key, hex"},      # adds --json and documents it
        )
        show.add_argument("--genesis", required=True, metavar="FILE")
        show.add_argument("--chain-id", required=True, metavar="ID")
        show.add_argument("--key-file", required=True, metavar="KEYFILE")
        add_password_option(show)                                  # --password-file / --password-env

What every command must keep, and the helper in ``medivote.cli.common`` for it
-----------------------------------------------------------------------------
* Exit status 0 / 1 / 2: return ``EXIT_OK``; raise ``CliError`` (1) or
  ``UsageError`` (2), or let a ``MediVoteError`` escape (1).  ``main`` prints
  one line on standard error; there is no traceback without ``--debug``.
* No secret in an argument, in the output or in an error:
  ``add_password_option`` + ``password_from_args`` (prompt without echo,
  ``--password-file``, or ``--password-env`` for tests), ``prompt_secret``,
  ``read_secret_line``.  There is no ``--password`` and options cannot be
  abbreviated (``Parser``).  An argument that should name a secret's file
  but names no file is not repeated in the error (``secret_file_label``):
  it may be the secret, typed in the wrong place.
* Key files: ``write_key_file`` (mode 0600, refuses to overwrite),
  ``load_key_file``, ``decrypt_key_file``, ``open_key_file``,
  ``load_signing_key``, ``checked_public``, ``public_of``.
* Output: ``out``, ``warn``, ``emit`` (text or, with ``--json``, the object
  whose keys the command documented in ``json_keys``), ``emit_json``;
  ``safe_text`` for every string that comes from a file.
* Input: ``parse_public_key``, ``load_genesis``.
* A new output file: ``write_new_file`` (exclusive create: it never replaces
  or writes through what is at the path, and leaves the whole file or none).
  Never "check that it does not exist, then write".
* ``--help`` says what a command does, what it writes and what it refuses:
  ``add_command`` requires ``writes=`` and ``refuses=``.
"""

from .main import build_parser, main

__all__ = ["build_parser", "main"]
