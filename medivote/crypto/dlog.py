"""Small discrete logarithms: recover ``m`` from ``m * G`` when ``m`` is small.

Exponential ElGamal decrypts to the group element ``m * G``, not to ``m``.
A tally total is at most the number of ballots, so ``m`` is found with
baby-step giant-step: a table of *baby steps* ``j * G`` is built once and
cached, and a search then walks the range in *giant steps* of one table
width, doing a single dictionary lookup per step.

Two details keep this cheap in pure Python:

* The table is keyed by the x coordinate alone.  ``j * G`` and ``-j * G``
  share an x coordinate, so one lookup against ``T`` baby steps answers for
  the ``2T + 1`` values ``c - T .. c + T`` around a block centre ``c``; the
  parity of y, stored next to ``j``, says on which side the match lies.
* Tables are cached per size (a power of two close to ``sqrt(max_value)``),
  so only the first call for a given size pays for the baby steps.

Limits
------
* ``max_value`` may be at most :data:`MAX_VALUE`.  A table never has more
  than :data:`MAX_TABLE_SIZE` entries (about 8 MB, and over a second to
  build), and every table size cached at once takes about 16 MB, far below
  the 100 MB budget for this module.  What limits the table is the time to
  build it, not memory: 512 entries serve ``max_value`` up to about
  260 000, 4096 entries serve 10**7.
* The search is **not constant time**: how long it takes depends on ``m``.
  It must only be given values that are about to be published anyway
  (decrypted tally totals).
* A failed search is the expensive case: it walks every block up to
  ``max_value`` before it raises.  Callers should pass the smallest bound
  they know (the number of ballots), not :data:`MAX_VALUE`.

Thread safety
-------------
:func:`solve` may be called from several threads at once.  A table is built
under a lock, exactly once per size, published only when complete and never
modified afterwards; lookups take no lock.  A thread that needs a table
another thread is building waits for it instead of building a second copy,
so the memory bound above holds under concurrency too.  The lock is a plain
:class:`threading.Lock`: do not ``fork`` a process while another thread is
inside its first :func:`solve` for a new size.
"""

from __future__ import annotations

import threading

from ..errors import CryptoError
from .group import G, Point

#: Largest ``max_value`` :func:`solve` accepts.  At this bound a failed search
#: costs about 33 000 point additions after the table is built.
MAX_VALUE = 2**32

#: Smallest and largest number of baby steps in one table.
MIN_TABLE_SIZE = 2**6
MAX_TABLE_SIZE = 2**16

# Table size -> {x coordinate of j*G: (j << 1) | (y of j*G is odd)} for 1 <= j <= size.
_TABLES: dict[int, dict[int, int]] = {}

# Held while a table is built, so concurrent first calls build each size once.
_TABLES_LOCK = threading.Lock()


def _table_size(max_value: int) -> int:
    """Smallest allowed power of two ``T`` with ``T * T > max_value`` (clamped)."""
    size = MIN_TABLE_SIZE
    while size < MAX_TABLE_SIZE and size * size <= max_value:
        size *= 2
    return size


def _baby_table(size: int) -> dict[int, int]:
    """The cached baby-step table with ``size`` entries, built on first use."""
    table = _TABLES.get(size)
    if table is None:
        with _TABLES_LOCK:
            table = _TABLES.get(size)  # another thread may have built it meanwhile
            if table is None:
                table = {}
                point = G
                for j in range(1, size + 1):
                    table[point.x] = (j << 1) | (point.y & 1)
                    point = point + G
                # Published only when complete: a reader never sees a partial
                # table, and tables are never changed after this line.
                _TABLES[size] = table
    return table


def solve(point: Point, max_value: int) -> int:
    """Return the ``m`` in ``[0, max_value]`` with ``m * G == point``.

    The group has prime order far above :data:`MAX_VALUE`, so there is at most
    one such ``m``; it is therefore also the smallest.  Raises
    :class:`CryptoError` when there is none (for example after decrypting with
    the wrong key) or when the arguments are invalid.  The point at infinity
    is ``0 * G``.
    """
    if not isinstance(point, Point):
        raise CryptoError("solve needs a group element")
    if isinstance(max_value, bool) or not isinstance(max_value, int):
        raise CryptoError("max_value must be an integer")
    if not 0 <= max_value <= MAX_VALUE:
        raise CryptoError("max_value out of range")
    if point.is_infinity:
        return 0

    size = _table_size(max_value)
    table = _baby_table(size)
    width = 2 * size + 1
    giant_step = -(G * width)

    # Block ``i`` has centre ``c = size + i * width`` and covers ``c - size ..
    # c + size``; the blocks tile 0, 1, 2, ... without gaps or overlaps.
    # Invariant: ``current == point - centre * G``.
    centre = size
    current = point - G * size
    while centre - size <= max_value:
        candidate: int | None = None
        if current.is_infinity:
            candidate = centre
        else:
            entry = table.get(current.x)
            if entry is not None:
                j = entry >> 1
                same_sign = (current.y & 1) == (entry & 1)
                candidate = centre + j if same_sign else centre - j
        if candidate is not None:
            # The solution is unique, so a candidate that is out of range or
            # (should the table ever be wrong) does not check out ends the search.
            if candidate <= max_value and G * candidate == point:
                return candidate
            break
        current = current + giant_step
        centre += width
    raise CryptoError("no discrete logarithm in the allowed range")
