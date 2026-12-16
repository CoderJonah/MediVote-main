"""Baby-step giant-step: boundaries, failures, the cache and its limits."""
import sys

import pytest

from medivote.crypto import dlog
from medivote.crypto.group import G, INFINITY, N, random_scalar
from medivote.errors import CryptoError


@pytest.fixture
def fresh_cache(monkeypatch):
    """Run a test against an empty table cache without disturbing other tests."""
    cache: dict[int, dict[int, int]] = {}
    monkeypatch.setattr(dlog, "_TABLES", cache)
    return cache


def test_every_value_in_a_small_range_and_none_beyond():
    # 0..400 crosses several blocks of the smallest table (width 129), so both
    # sides of every block centre, the centres themselves and the block edges
    # are all exercised.
    limit = 400
    point = INFINITY
    for m in range(limit + 1):
        assert dlog.solve(point, limit) == m
        point = point + G
    for beyond in range(limit + 1, limit + 140):
        with pytest.raises(CryptoError):
            dlog.solve(point, limit)
        point = point + G


@pytest.mark.parametrize(
    "max_value",
    [0, 1, 2, 63, 64, 65, 127, 128, 129, 130, 257, 258, 1000, 4095, 4096, 4097, 10**5, 10**7],
)
def test_boundaries(max_value):
    assert dlog.solve(INFINITY, max_value) == 0
    assert dlog.solve(G * max_value, max_value) == max_value
    if max_value >= 1:
        assert dlog.solve(G, max_value) == 1
        assert dlog.solve(G * (max_value - 1), max_value) == max_value - 1
    with pytest.raises(CryptoError):
        dlog.solve(G * (max_value + 1), max_value)
    with pytest.raises(CryptoError):
        dlog.solve(G * (max_value + 2), max_value)


@pytest.mark.parametrize("max_value", [5000, 20_000, 10**5, 10**6])
def test_block_edges_for_every_table_size(max_value):
    """Values at the start, centre and end of the first, middle and last blocks."""
    size = dlog._table_size(max_value)
    width = 2 * size + 1
    last = max_value // width
    assert last >= 2
    for block in {0, 1, last // 2, last - 1, last}:
        start = block * width
        centre, end = start + size, start + 2 * size
        for m in {start, start + 1, centre - 1, centre, centre + 1, end - 1, end, end + 1}:
            if m <= max_value:
                assert dlog.solve(G * m, max_value) == m
            else:
                with pytest.raises(CryptoError):
                    dlog.solve(G * m, max_value)


def test_ten_million_works():
    top = 10**7
    for m in [0, 1, 2, 4096, 8193, 5 * 10**6, 9_999_999, top]:
        assert dlog.solve(G * m, top) == m
    for m in [top + 1, top + 8193, 2 * top]:
        with pytest.raises(CryptoError):
            dlog.solve(G * m, top)


def test_range_is_respected_even_when_the_table_could_answer():
    # 100 sits inside the first block of every table; the limit must still win.
    assert dlog.solve(G * 100, 100) == 100
    with pytest.raises(CryptoError):
        dlog.solve(G * 100, 99)
    with pytest.raises(CryptoError):
        dlog.solve(G, 0)


def test_negative_and_unrelated_points_are_not_solved():
    # -k*G shares its x coordinate with k*G; it must never be mistaken for it.
    point = INFINITY
    for k in range(1, 300):
        point = point - G
        assert point == G * (N - k)
        with pytest.raises(CryptoError):
            dlog.solve(point, 1000)
    for _ in range(5):
        with pytest.raises(CryptoError):
            dlog.solve(G * random_scalar(), 5000)


def test_random_values():
    for limit in [10, 1000, 70_000]:
        for _ in range(20):
            m = random_scalar() % (limit + 1)
            assert dlog.solve(G * m, limit) == m


def test_invalid_arguments():
    for bad_point in [None, 5, (1, 2), G.to_bytes(), "02" + "00" * 32]:
        with pytest.raises(CryptoError):
            dlog.solve(bad_point, 10)  # type: ignore[arg-type]
    for bad_max in [-1, True, False, None, "10", dlog.MAX_VALUE + 1, N]:
        with pytest.raises(CryptoError):
            dlog.solve(G, bad_max)  # type: ignore[arg-type]
        with pytest.raises(CryptoError):
            dlog.solve(INFINITY, bad_max)  # type: ignore[arg-type]
    with pytest.raises(CryptoError):
        dlog.solve(G, 10.0)  # type: ignore[arg-type]


def test_table_size_grows_with_the_range_and_is_capped():
    assert dlog._table_size(0) == dlog.MIN_TABLE_SIZE
    assert dlog._table_size(dlog.MIN_TABLE_SIZE**2 - 1) == dlog.MIN_TABLE_SIZE
    assert dlog._table_size(dlog.MIN_TABLE_SIZE**2) == 2 * dlog.MIN_TABLE_SIZE
    assert dlog._table_size(10**5) == 512
    assert dlog._table_size(10**7) == 4096
    assert dlog._table_size(dlog.MAX_VALUE) == dlog.MAX_TABLE_SIZE
    assert dlog._table_size(10**30) == dlog.MAX_TABLE_SIZE
    previous = 0
    for exponent in range(0, 33):
        size = dlog._table_size(2**exponent)
        assert size >= previous and size & (size - 1) == 0
        assert dlog.MIN_TABLE_SIZE <= size <= dlog.MAX_TABLE_SIZE
        previous = size


def test_tables_are_cached_by_size_and_reused(fresh_cache):
    assert dlog.solve(G * 77, 1000) == 77
    assert set(fresh_cache) == {64}
    table = fresh_cache[64]
    assert len(table) == 64
    assert dlog.solve(G * 999, 4000) == 999
    assert fresh_cache[64] is table and set(fresh_cache) == {64}
    assert dlog.solve(G * 99_999, 10**5) == 99_999
    assert set(fresh_cache) == {64, 512}
    assert len(fresh_cache[512]) == 512
    # Infinity and invalid arguments are answered without building anything.
    fresh_cache.clear()
    assert dlog.solve(INFINITY, 10**7) == 0
    with pytest.raises(CryptoError):
        dlog.solve(G, -1)
    assert fresh_cache == {}


def test_table_contents(fresh_cache):
    dlog.solve(G, 10)
    table = fresh_cache[64]
    point = G
    for j in range(1, 65):
        assert table[point.x] == (j << 1) | (point.y & 1)
        point = point + G
    assert point.x not in table  # 65*G is beyond the table


def test_a_corrupt_table_can_never_produce_a_wrong_answer(fresh_cache):
    assert dlog.solve(G * 5, 100) == 5
    # 5 is found as 64 - 59; make the table claim that 59*G is 58*G.
    target = G * 59
    entry = fresh_cache[64][target.x]
    assert entry >> 1 == 59
    fresh_cache[64][target.x] = (58 << 1) | (entry & 1)
    with pytest.raises(CryptoError):
        dlog.solve(G * 5, 100)
    # Flipping the stored sign must not turn 5 into 123 either.
    fresh_cache[64][target.x] = entry ^ 1
    with pytest.raises(CryptoError):
        dlog.solve(G * 5, 200)


def _footprint(cache: dict[int, dict[int, int]]) -> int:
    total = 0
    for table in cache.values():
        total += sys.getsizeof(table)
        total += sum(sys.getsizeof(k) + sys.getsizeof(v) for k, v in table.items())
    return total


def test_small_tables_use_little_memory(fresh_cache):
    dlog.solve(G * 3, 10**5)
    dlog.solve(G * 3, 10**7)
    assert set(fresh_cache) == {512, 4096}
    assert _footprint(fresh_cache) < 2 * 1024 * 1024


@pytest.mark.slow
def test_largest_range_and_total_memory(fresh_cache):
    top = dlog.MAX_VALUE
    for m in [top, top - 1, top // 2 + 12345, 131073, 1]:
        assert dlog.solve(G * m, top) == m
    for m in [top + 1, top + 131073]:
        with pytest.raises(CryptoError):
            dlog.solve(G * m, top)
    assert set(fresh_cache) == {dlog.MAX_TABLE_SIZE}
    # Fill the cache with every table size there is: the worst case for memory.
    size = dlog.MIN_TABLE_SIZE
    while size <= dlog.MAX_TABLE_SIZE:
        dlog._baby_table(size)
        size *= 2
    assert len(fresh_cache) == 11
    assert _footprint(fresh_cache) < 100 * 1024 * 1024
