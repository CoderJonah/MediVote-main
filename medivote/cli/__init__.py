"""The ``medivote`` command line.

``main(argv)`` runs one command and returns its exit status; it is the
``medivote`` console script and what ``python3 -m medivote.cli`` calls.
See ``medivote.cli.main`` for how command groups are found and
``medivote.cli.common`` for the rules every command follows.
"""

from .main import build_parser, main

__all__ = ["build_parser", "main"]
