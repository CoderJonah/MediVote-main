"""Static files: how a node serves the voting page from its own origin.

The page's Content-Security-Policy says ``connect-src 'self'``: it may talk
only to the origin it was loaded from.  So the node that answers its API
calls also hands out its files, from one directory the operator names (the
repository's ``web/``).  Nothing is served unless a directory is configured.

What is served, and what is not
-------------------------------
* ``GET`` only, and only outside ``/v1/`` (the API owns that prefix, so a
  file can never stand in for an API answer).
* The request path is taken literally: segments of ``A-Z a-z 0-9 . _ -``
  that start with a letter, a digit or ``_``.  No percent-encoding, no query
  string, no empty segment, no ``.`` or ``..``, no backslash, no dot files.
  ``/`` alone means ``/index.html``; no other directory has an index and
  there are no directory listings.
* Only regular files whose name ends in one of :data:`CONTENT_TYPES`
  (``.html .mjs .js .css .json .svg``, lower case).  Everything else is
  refused before the disk is touched.
* No symbolic links, anywhere below the directory: every segment is opened
  relative to the one before it with ``O_NOFOLLOW``, so a link is refused
  whether it points outside or inside, and a link swapped in while a request
  runs is refused too.  (The configured directory itself may be reached
  through links; it is resolved once, when the node starts.)
* Nothing below a directory named in :data:`REFUSED_DIRECTORIES` (``tests``,
  ``node_modules``; the name is compared without regard to case): the page's
  own tests live in ``web/tests``, they are not part of the page, and nothing
  the page loads comes from there.  Refused before the disk is touched.
* At most :data:`MAX_STATIC_BYTES` per file and :data:`MAX_DEPTH` segments.

Every refusal is the same 404: a client cannot tell a missing file from a
link, a dot file or a file of another type.

Headers on every file: :data:`STATIC_HEADERS` (``nosniff``, ``no-store``,
``no-referrer``) and :data:`STATIC_CSP`, which is the policy of the page's own
``<meta>`` tag plus ``frame-ancestors 'none'`` (a meta tag cannot say that).
"""

from __future__ import annotations

import os
import re
import stat
from dataclasses import dataclass
from typing import Optional, Union

from ..errors import ValidationError

PathLike = Union[str, "os.PathLike[str]"]

MAX_STATIC_BYTES = 2 * 1024 * 1024
MAX_DEPTH = 8
INDEX_NAME = "index.html"

#: The only kinds of file that are served, by the end of the name (lower case).
CONTENT_TYPES: dict[str, str] = {
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".json": "application/json",
    ".mjs": "text/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
}

#: Directories whose files are never served, wherever below the root they are (lower case).
REFUSED_DIRECTORIES: frozenset[str] = frozenset({"tests", "node_modules"})

#: The policy sent with every file.  Scripts and styles from this origin only, no inline
#: code, requests to this origin only, nothing else at all, and no framing.
STATIC_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'none'; "
    "font-src 'none'; media-src 'none'; object-src 'none'; frame-src 'none'; worker-src 'none'; "
    "manifest-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

#: Sent with every file besides the Content-Security-Policy.
STATIC_HEADERS: tuple[tuple[str, str], ...] = (
    ("X-Content-Type-Options", "nosniff"),
    ("Cache-Control", "no-store"),
    ("Referrer-Policy", "no-referrer"),
)

_SEGMENT_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")
_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NONBLOCK", 0)
_DIR_FLAGS = _OPEN_FLAGS | getattr(os, "O_DIRECTORY", 0)


@dataclass(frozen=True)
class StaticFile:
    """One file to send: its bytes and its content type."""

    data: bytes
    content_type: str


def content_type_of(name: str) -> Optional[str]:
    """The content type for a file name, or ``None`` if files of that kind are not served."""
    dot = name.rfind(".")
    return None if dot <= 0 else CONTENT_TYPES.get(name[dot:])


def split_path(path: str) -> Optional[tuple[str, ...]]:
    """The segments of a request path that may name a file, or ``None`` if it may not.

    Pure: nothing here looks at the disk.  ``/`` gives ``("index.html",)``.
    """
    if not isinstance(path, str) or not path.startswith("/"):
        return None
    if path == "/":
        return (INDEX_NAME,)
    segments = tuple(path[1:].split("/"))
    if len(segments) > MAX_DEPTH or not all(_SEGMENT_RE.fullmatch(segment) for segment in segments):
        return None
    if content_type_of(segments[-1]) is None:
        return None
    if any(segment.lower() in REFUSED_DIRECTORIES for segment in segments[:-1]):
        return None  # a directory of tests or of somebody else's packages: not the page
    return segments


class StaticFiles:
    """The files under one directory.  See the module docstring for what is refused."""

    def __init__(self, directory: PathLike) -> None:
        text = os.fspath(directory)
        if not isinstance(text, str) or not text or "\x00" in text:
            raise ValidationError("the static directory must be a path")
        self._root = os.path.realpath(text)

    @property
    def root(self) -> str:
        return self._root

    def lookup(self, path: str) -> Optional[StaticFile]:
        """The file a request path names, or ``None`` (always answered with the same 404).  Never raises."""
        segments = split_path(path)
        if segments is None:
            return None
        kind = content_type_of(segments[-1])
        if kind is None or os.open not in os.supports_dir_fd or not getattr(os, "O_NOFOLLOW", 0):
            return None  # without openat and O_NOFOLLOW links cannot be ruled out: serve nothing
        opened: list[int] = []
        try:
            current = os.open(self._root, _DIR_FLAGS & ~getattr(os, "O_NOFOLLOW", 0))
            opened.append(current)
            for segment in segments[:-1]:
                current = os.open(segment, _DIR_FLAGS, dir_fd=current)
                opened.append(current)
            handle = os.open(segments[-1], _OPEN_FLAGS, dir_fd=current)
            opened.append(handle)
            info = os.fstat(handle)
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_STATIC_BYTES:
                return None
            chunks: list[bytes] = []
            remaining = MAX_STATIC_BYTES + 1
            while remaining > 0:
                chunk = os.read(handle, min(remaining, 1 << 20))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            data = b"".join(chunks)
            if len(data) > MAX_STATIC_BYTES:
                return None
            return StaticFile(data, kind)
        except (OSError, ValueError):
            return None
        finally:
            for fd in reversed(opened):
                try:
                    os.close(fd)
                except OSError:
                    pass
