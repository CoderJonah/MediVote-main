"""Mempool: a bounded first-in, first-out pool of pending transactions."""
import pytest

from medivote.chain.mempool import DEFAULT_MAX_BYTES, DEFAULT_MAX_TXS, Mempool, MempoolFull
from medivote.chain.tx import unsigned_tx
from medivote.errors import ValidationError

from .test_chain_app import CHAIN, Toy


def tx(n, pad=0):
    return unsigned_tx(CHAIN, "counter_bump", {"counter": "c" + "x" * pad, "n": n})


def size(transaction):
    return len(transaction.encode())


def ids(transactions):
    return [t.tx_id for t in transactions]


# -- construction -----------------------------------------------------------------


def test_defaults_are_the_documented_limits():
    assert (DEFAULT_MAX_TXS, DEFAULT_MAX_BYTES) == (5000, 64 << 20)
    pool = Mempool()
    assert len(pool) == 0 and pool.total_bytes == 0
    assert pool.take(10, 1 << 20) == []
    same = Mempool(max_txs=5000, max_bytes=64 << 20)
    assert len(same) == 0


@pytest.mark.parametrize("name", ["max_txs", "max_bytes", "max_remembered"])
@pytest.mark.parametrize("bad", [0, -1, True, 1.5, "10", None])
def test_limits_must_be_positive_integers(name, bad):
    with pytest.raises(ValueError):
        Mempool(**{name: bad})


def test_mempool_full_is_a_validation_error():
    assert issubclass(MempoolFull, ValidationError)


# -- add ----------------------------------------------------------------------------


def test_add_keeps_arrival_order_and_counts_bytes():
    pool = Mempool()
    txs = [tx(n, pad=n) for n in range(1, 6)]
    for t in txs:
        assert pool.add(t) is True
    assert len(pool) == 5
    assert pool.total_bytes == sum(size(t) for t in txs)
    assert pool.take(100, 1 << 20) == txs
    for t in txs:
        assert t.tx_id in pool
    assert tx(99).tx_id not in pool
    assert "not an id" not in pool and None not in pool


def test_adding_the_same_transaction_twice_changes_nothing():
    pool = Mempool()
    first = tx(1)
    again = unsigned_tx(CHAIN, "counter_bump", {"n": 1, "counter": "c"})  # equal content, another object
    assert again.tx_id == first.tx_id
    assert pool.add(first) is True
    assert pool.add(first) is False
    assert pool.add(again) is False
    assert len(pool) == 1 and pool.total_bytes == size(first)


@pytest.mark.parametrize("bad", [None, b"bytes", "text", {"type": "counter_bump"}, 7])
def test_only_transactions_are_added(bad):
    pool = Mempool()
    with pytest.raises(TypeError):
        pool.add(bad)
    assert len(pool) == 0


def test_the_count_limit_is_enforced_and_room_returns():
    pool = Mempool(max_txs=3)
    txs = [tx(n) for n in range(1, 6)]
    assert [pool.add(t) for t in txs] == [True, True, True, False, False]
    assert len(pool) == 3 and not pool.has_room_for(txs[3])
    assert txs[3].tx_id not in pool
    pool.remove([txs[0].tx_id])
    assert pool.has_room_for(txs[3])
    assert pool.add(txs[3]) is True
    assert pool.take(10, 1 << 20) == [txs[1], txs[2], txs[3]]


def test_the_byte_limit_is_exact():
    a, b = tx(1), tx(2)
    assert size(a) == size(b)
    exact = Mempool(max_bytes=2 * size(a))
    assert exact.add(a) and exact.add(b)
    assert exact.total_bytes == 2 * size(a)
    one_short = Mempool(max_bytes=2 * size(a) - 1)
    assert one_short.add(a) is True
    assert one_short.has_room_for(b) is False
    assert one_short.add(b) is False
    assert len(one_short) == 1 and one_short.total_bytes == size(a)
    # a smaller transaction still fits where a bigger one did not
    big, small = tx(3, pad=200), tx(4)
    pool = Mempool(max_bytes=size(a) + size(small))
    assert pool.add(a) and not pool.add(big) and pool.add(small)


def test_a_transaction_bigger_than_the_whole_pool_is_refused():
    big = tx(1, pad=500)
    pool = Mempool(max_bytes=size(big) - 1)
    assert pool.add(big) is False
    assert len(pool) == 0 and pool.total_bytes == 0


# -- take ---------------------------------------------------------------------------


def test_take_is_oldest_first_and_removes_nothing():
    pool = Mempool()
    txs = [tx(n) for n in range(1, 8)]
    for t in txs:
        pool.add(t)
    assert pool.take(3, 1 << 20) == txs[:3]
    assert pool.take(3, 1 << 20) == txs[:3]
    assert pool.take(0, 1 << 20) == []
    assert pool.take(-1, 1 << 20) == []
    assert pool.take(100, 0) == []
    assert pool.take(100, -5) == []
    assert len(pool) == 7


def test_take_respects_the_byte_budget_exactly():
    pool = Mempool()
    txs = [tx(n) for n in range(1, 6)]
    for t in txs:
        pool.add(t)
    each = size(txs[0])
    assert pool.take(100, 3 * each) == txs[:3]
    assert pool.take(100, 3 * each - 1) == txs[:2]
    assert pool.take(100, each - 1) == []


def test_take_passes_over_a_transaction_that_does_not_fit():
    pool = Mempool()
    small1, big, small2, small3 = tx(1), tx(2, pad=300), tx(3), tx(4)
    for t in (small1, big, small2, small3):
        pool.add(t)
    budget = size(small1) + size(small2) + size(small3)
    assert budget < size(small1) + size(big)
    assert pool.take(100, budget) == [small1, small2, small3]
    assert pool.take(2, budget) == [small1, small2]
    assert pool.take(100, 1 << 20) == [small1, big, small2, small3]  # the big one keeps its place


@pytest.mark.parametrize("args", [(True, 10), (10, True), (1.0, 10), (10, 1.0), ("1", 10), (10, None)])
def test_take_wants_integers(args):
    pool = Mempool()
    pool.add(tx(1))
    with pytest.raises(TypeError):
        pool.take(*args)


# -- remove -------------------------------------------------------------------------


def test_remove_drops_only_what_is_named_and_ignores_the_unknown():
    pool = Mempool()
    txs = [tx(n, pad=n) for n in range(1, 6)]
    for t in txs:
        pool.add(t)
    pool.remove([txs[1].tx_id, txs[3].tx_id, b"\x00" * 32, txs[1].tx_id])
    assert pool.take(10, 1 << 20) == [txs[0], txs[2], txs[4]]
    assert pool.total_bytes == size(txs[0]) + size(txs[2]) + size(txs[4])
    assert txs[1].tx_id not in pool
    pool.remove(iter([]))
    pool.remove(t.tx_id for t in txs)
    assert len(pool) == 0 and pool.total_bytes == 0


def test_a_removed_transaction_may_come_back_at_the_end():
    pool = Mempool()
    a, b, c = tx(1), tx(2), tx(3)
    for t in (a, b, c):
        pool.add(t)
    pool.remove([a.tx_id])
    assert not pool.was_committed(a.tx_id)
    assert pool.add(a) is True
    assert pool.take(10, 1 << 20) == [b, c, a]


# -- the memory of committed transactions ---------------------------------------------


def test_committed_transactions_leave_the_pool_and_are_refused_afterwards():
    pool = Mempool()
    a, b, c = tx(1), tx(2), tx(3)
    for t in (a, b):
        pool.add(t)
    pool.mark_committed([a.tx_id, c.tx_id])  # c was never pending here: it came in someone else's block
    assert pool.take(10, 1 << 20) == [b]
    assert pool.total_bytes == size(b)
    assert pool.was_committed(a.tx_id) and pool.was_committed(c.tx_id) and not pool.was_committed(b.tx_id)
    assert pool.add(a) is False and pool.add(c) is False
    assert len(pool) == 1
    assert a.tx_id not in pool and c.tx_id not in pool


def test_the_memory_of_committed_ids_is_bounded_and_forgets_the_oldest_first():
    pool = Mempool(max_remembered=3)
    txs = [tx(n) for n in range(1, 7)]
    pool.mark_committed(ids(txs[:3]))
    assert all(pool.was_committed(i) for i in ids(txs[:3]))
    pool.mark_committed([txs[3].tx_id])
    assert not pool.was_committed(txs[0].tx_id)
    assert all(pool.was_committed(i) for i in ids(txs[1:4]))
    # a forgotten id is accepted again: the pool is hygiene, the handlers are the replay protection
    assert pool.add(txs[0]) is True
    # seeing an id again makes it the newest
    pool.mark_committed([txs[1].tx_id])
    pool.mark_committed(ids(txs[4:6]))
    assert pool.was_committed(txs[1].tx_id)
    assert not pool.was_committed(txs[2].tx_id) and not pool.was_committed(txs[3].tx_id)


def test_the_memory_never_grows_past_its_bound():
    pool = Mempool(max_remembered=50)
    for start in range(0, 1000, 7):
        pool.mark_committed(ids(tx(n) for n in range(start, start + 7)))
        assert len(pool._committed) <= 50
    assert len(pool._committed) == 50
    one_batch = Mempool(max_remembered=5)
    one_batch.mark_committed(ids(tx(n) for n in range(100)))
    assert len(one_batch._committed) == 5
    assert all(one_batch.was_committed(tx(n).tx_id) for n in range(95, 100))


def test_clear_empties_the_pool_but_keeps_the_memory():
    pool = Mempool()
    a, b = tx(1), tx(2)
    pool.add(a)
    pool.add(b)
    pool.mark_committed([a.tx_id])
    pool.clear()
    assert len(pool) == 0 and pool.total_bytes == 0 and pool.take(10, 1 << 20) == []
    assert pool.add(a) is False  # still remembered as committed
    assert pool.add(b) is True


def test_bytes_are_accounted_through_any_sequence_of_operations():
    import random

    rng = random.Random(20261216)
    pool = Mempool(max_txs=40, max_bytes=6000, max_remembered=30)
    universe = [tx(n, pad=rng.randrange(0, 150)) for n in range(120)]
    model: dict[bytes, object] = {}
    for _ in range(3000):
        t = rng.choice(universe)
        action = rng.randrange(4)
        if action <= 1:
            fits = len(model) < 40 and sum(size(x) for x in model.values()) + size(t) <= 6000
            expected = t.tx_id not in model and not pool.was_committed(t.tx_id) and fits
            assert pool.add(t) is expected
            if expected:
                model[t.tx_id] = t
        elif action == 2:
            pool.remove([t.tx_id])
            model.pop(t.tx_id, None)
        else:
            pool.mark_committed([t.tx_id])
            model.pop(t.tx_id, None)
        assert len(pool) == len(model) <= 40
        assert pool.total_bytes == sum(size(x) for x in model.values()) <= 6000
        assert pool.take(1000, 1 << 30) == list(model.values())
        assert len(pool._committed) <= 30


def test_signed_transactions_are_identified_with_their_signature():
    toy = Toy()
    first = toy.kv("a", 1, 0)
    other_signer = toy.kv("a", 1, 0, signer=toy.admin2)
    pool = Mempool()
    assert pool.add(first) and pool.add(other_signer)
    assert first.tx_id != other_signer.tx_id
    assert pool.take(10, 1 << 20) == [first, other_signer]


# -- take with a work budget ---------------------------------------------------------


def cost_by_padding(transaction):
    """A transaction with a padded counter name is an expensive one."""
    return 40 if "x" in transaction.payload["counter"] else 1


def test_take_passes_over_what_would_go_over_the_work_budget():
    pool = Mempool()
    heavy = [tx(n, pad=3) for n in range(1, 5)]
    cheap = [tx(n) for n in range(5, 8)]
    for t in heavy + cheap:
        pool.add(t)
    # two heavy ones fit (80), the next two are passed over, the cheap ones behind them are not
    assert pool.take(100, 1 << 20, max_cost=100, cost=cost_by_padding) == heavy[:2] + cheap
    assert pool.take(100, 1 << 20, max_cost=80, cost=cost_by_padding) == heavy[:2]  # exactly the budget
    assert pool.take(100, 1 << 20, max_cost=79, cost=cost_by_padding) == heavy[:1] + cheap
    assert pool.take(100, 1 << 20, max_cost=0, cost=cost_by_padding) == []
    assert pool.take(3, 1 << 20, max_cost=100, cost=cost_by_padding) == heavy[:2] + cheap[:1]
    assert pool.take(100, 1 << 20) == heavy + cheap  # without a budget: as before
    assert len(pool) == 7


def test_take_hands_on_a_transaction_whose_cost_is_not_known():
    """The block builder refuses and reports it, which is how it leaves the pool."""
    pool = Mempool()
    odd, fine = tx(1, pad=2), tx(2)
    pool.add(odd)
    pool.add(fine)

    def cost(transaction):
        if transaction is odd:
            raise ValidationError("unknown transaction type")
        return 1

    assert pool.take(100, 1 << 20, max_cost=1, cost=cost) == [odd, fine]


@pytest.mark.parametrize(
    "kwargs", [{"max_cost": 5}, {"cost": cost_by_padding}, {"max_cost": True, "cost": cost_by_padding},
               {"max_cost": 1.5, "cost": cost_by_padding}]
)
def test_take_wants_a_work_budget_and_a_cost_together(kwargs):
    pool = Mempool()
    pool.add(tx(1))
    with pytest.raises(TypeError):
        pool.take(10, 1 << 20, **kwargs)


def test_due_for_recheck_is_least_recently_checked_first_also_below_the_limit():
    """A caller that stops early must not be handed the same transactions first every time."""
    pool = Mempool()
    txs = [tx(n) for n in range(1, 5)]
    for t in txs:
        pool.add(t)
    pool.block_committed()
    assert pool.due_for_recheck(10) == txs
    pool.mark_checked(txs[0])
    pool.mark_checked(txs[2])
    pool.block_committed()
    assert pool.due_for_recheck(10) == [txs[1], txs[3], txs[0], txs[2]]
    assert pool.due_for_recheck(3) == [txs[1], txs[3], txs[0]]
