"""Benchmark the secp256k1 group arithmetic in ``medivote.crypto.group``.

Run from the repository root::

    python3 tools/bench_group.py            # the full table (some ten seconds)
    python3 tools/bench_group.py --quick    # fewer operations, fewer repeats
    python3 tools/bench_group.py --json     # machine readable

Every line is the *best* of ``--repeat`` timed passes, because the machines
this runs on are shared and noisy: the minimum is the least disturbed pass.
Inputs are derived from fixed hashes, so two runs time the same work.

"Fresh" lines use points the module has not multiplied before: its cache of
recently multiplied points is emptied before every pass, so they show the
cost of a first use.  "Same" lines reuse the same points, which is what a
verifier does with an election key.  The generator table is built once per
process; that cost has a line of its own and is not part of any other line.

The script only needs the public API that has always existed (``G``,
``Point``, ``multi_mul``, ...).  Lines for newer additions (``FixedBase``,
``sum_points``) are skipped when the module does not have them, so the same
script measures the code before and after an optimisation.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from medivote.crypto import group  # noqa: E402
from medivote.crypto.group import (  # noqa: E402
    G,
    INFINITY,
    Point,
    hash_to_point,
    hash_to_scalar,
    multi_mul,
)

Row = tuple[str, int, int, str]  # name, best nanoseconds per unit, units per pass, unit


def _scalar(label: str, index: int) -> int:
    return hash_to_scalar("bench/" + label, index.to_bytes(4, "big")) or 1


def _point(label: str, index: int) -> Point:
    return hash_to_point("bench/" + label, index.to_bytes(4, "big"))


def _fresh() -> None:
    """Forget every cached table of a variable point, but keep the generator's.

    ``clear_caches`` also drops the generator table, which a process builds
    once; rebuilding it here keeps that one-time cost out of the timed pass
    (it has a line of its own).
    """
    clear = getattr(group, "clear_caches", None)
    if clear is not None:
        clear()
        G * 3


def _best(repeat: int, work: Callable[[], object], setup: Callable[[], object] | None = None) -> int:
    """Smallest wall time, in nanoseconds, of ``repeat`` calls of ``work``."""
    best = -1
    for _ in range(repeat):
        if setup is not None:
            setup()
        start = time.perf_counter_ns()
        work()
        elapsed = time.perf_counter_ns() - start
        if best < 0 or elapsed < best:
            best = elapsed
    return best


def run(count: int, repeat: int, sizes: list[int]) -> list[Row]:
    rows: list[Row] = []

    def add(name: str, total_ns: int, units: int, unit: str = "op") -> None:
        rows.append((name, total_ns // units, units, unit))

    clear = getattr(group, "clear_caches", None)
    if clear is not None:
        build_ns = _best(min(repeat, 3), lambda: G * 3, clear)
        add("generator table: build  (once per process)", build_ns, 1, "table")
    G * 3  # from here on the generator table exists
    scalars = [_scalar("k", i) for i in range(2 * count)]
    points = [_point("p", i) for i in range(2 * count)]
    ks, ls = scalars[:count], scalars[count:]
    ps, qs = points[:count], points[count:]

    def base() -> None:
        for k in ks:
            G * k

    add("base multiplication  k*G", _best(repeat, base), count)

    def variable() -> None:
        for k, p in zip(ks, ps):
            p * k

    add("variable base  k*P  (fresh P)", _best(repeat, variable, _fresh), count)

    def variable_repeated() -> None:
        p = ps[0]
        for k in ks:
            p * k

    add("variable base  k*P  (same P)", _best(repeat, variable_repeated), count)

    def double_g() -> None:
        for k, l, p in zip(ks, ls, ps):
            multi_mul([(k, G), (l, p)])

    add("double scalar  a*G + b*P  (fresh P)", _best(repeat, double_g, _fresh), count)

    def double_var() -> None:
        for k, l, p, q in zip(ks, ls, ps, qs):
            multi_mul([(k, p), (l, q)])

    add("double scalar  a*P + b*Q  (fresh P, Q)", _best(repeat, double_var, _fresh), count)

    def double_repeated() -> None:
        p, q = ps[0], qs[0]
        for k, l in zip(ks, ls):
            multi_mul([(k, p), (l, q)])

    add("double scalar  a*P + b*Q  (same P, Q)", _best(repeat, double_repeated), count)

    def ring_member() -> None:
        # What verifying one ring member costs: s*G + c*M and s*H + c*I,
        # with H and I the same for every member and M always new.
        base_h, image = ps[0], qs[0]
        for k, l, member in zip(ks, ls, ps[1:]):
            multi_mul([(k, G), (l, member)])
            multi_mul([(k, base_h), (l, image)])

    add("ring member  (s*G + c*M, s*H + c*I)", _best(repeat, ring_member, _fresh), count - 1)

    for size in sizes:
        terms_k = [_scalar("m", i) for i in range(size)]
        terms_p = [_point("m", i) for i in range(size)]
        pairs = list(zip(terms_k, terms_p))
        passes = max(1, repeat if size < 256 else min(repeat, 3))
        add(
            f"multi_mul of {size} terms  (fresh points)",
            _best(passes, lambda: multi_mul(pairs), _fresh),
            size,
            "term",
        )

    def addition() -> None:
        for p, q in zip(ps, qs):
            p + q

    add("point addition  P + Q", _best(repeat, addition), count)

    many = [_point("s", i) for i in range(256)]

    def chain_sum() -> None:
        total = INFINITY
        for p in many:
            total = total + p

    add("sum of 256 points with +", _best(repeat, chain_sum), 256, "point")

    sum_points = getattr(group, "sum_points", None)
    if sum_points is not None:
        add("sum of 256 points with sum_points", _best(repeat, lambda: sum_points(many)), 256, "point")

    fixed_base = getattr(group, "FixedBase", None)
    if fixed_base is not None:
        for window in (4, 6, 8):
            target = ps[0]
            add(
                f"FixedBase(P, window={window}): build",
                _best(min(repeat, 3), lambda: fixed_base(target, window=window)),
                1,
                "table",
            )
            table = fixed_base(target, window=window)

            def fixed() -> None:
                for k in ks:
                    table * k

            add(f"FixedBase(P, window={window}): k*P", _best(repeat, fixed), count)

        table_h = fixed_base(ps[0], window=6)
        table_i = fixed_base(qs[0], window=6)

        def ring_member_fixed() -> None:
            for k, l, member in zip(ks, ls, ps[1:]):
                multi_mul([(k, G), (l, member)])
                multi_mul([(k, table_h), (l, table_i)])

        add(
            "ring member with FixedBase H and I",
            _best(repeat, ring_member_fixed, _fresh),
            count - 1,
        )
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--repeat", type=int, default=7, help="timed passes per line (best is kept)")
    parser.add_argument("--count", type=int, default=60, help="operations per pass")
    parser.add_argument("--quick", action="store_true", help="fewer operations and passes")
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    args = parser.parse_args()
    if args.repeat < 1 or args.count < 2:
        parser.error("--repeat must be at least 1 and --count at least 2")
    count, repeat = (20, 3) if args.quick else (args.count, args.repeat)
    sizes = [4, 16, 64] if args.quick else [4, 16, 64, 256, 1024]
    rows = run(count, repeat, sizes)
    if args.json:
        print(json.dumps([{"name": n, "ns": ns, "units": u, "unit": unit} for n, ns, u, unit in rows], indent=1))
        return 0
    print(f"best of {repeat} passes; microseconds per unit")
    for name, ns, _units, unit in rows:
        print(f"  {name:<44s} {ns // 1000:>8d}.{ns % 1000 // 100} us/{unit}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
