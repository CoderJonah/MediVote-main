"""ChainDriver: consensus, the block store and the application over many heights.

Three kinds of tests:

* one driver fed by hand (proposals and votes signed in the test, blocks built
  by a reference application), for every rule the driver adds to consensus;
* a chain with a single validator, which decides alone, for snapshots and
  restarts;
* ``SimNet``, a deterministic simulation of several nodes with a virtual
  clock, random delays, message loss, partitions and crashes.
"""
import dataclasses
import heapq
import os
import random
import shutil

import pytest

import medivote.chain.driver as driver_module
from medivote.chain.app import ChainApp
from medivote.chain.block import Block, make_block
from medivote.chain.commit import PRECOMMIT, PREVOTE
from medivote.chain.consensus import (
    Broadcast,
    Decide,
    Proposal,
    ScheduleTimeout,
    Timeout,
    TimeoutConfig,
    Vote,
    sign_proposal,
    sign_vote,
    verify_evidence,
)
from medivote.chain.driver import NEW_HEIGHT, ChainDriver
from medivote.chain.genesis import ChainParams
from medivote.chain.mempool import Mempool, MempoolFull
from medivote.chain.state import State
from medivote.chain.store import BlockStore
from medivote.errors import ChainError, StorageError, ValidationError

from .test_chain_app import CHAIN, GENESIS_TIME, SMALL, Toy, rebody, reheader

START = GENESIS_TIME + 60_000
FAST = TimeoutConfig(propose_ms=400, prevote_ms=200, precommit_ms=200, delta_ms=100)
INTERVAL = SMALL.block_interval_ms
DRIFT = SMALL.max_clock_drift_ms
FIRST = object()


class Clock:
    def __init__(self, now=START):
        self.now = now

    def __call__(self):
        return self.now


class Bench:
    """Builds drivers over directories under one root and closes their stores when the test ends."""

    def __init__(self, root):
        self.root = root
        self.clock = Clock()
        self.stores = []

    def driver(self, toy, *, key=FIRST, name="node", cls=ChainDriver, app=None, guard=True, snapshots=True, **kwargs):
        directory = self.root / name
        store = BlockStore(directory / "store", toy.genesis)
        self.stores.append(store)
        kwargs.setdefault("clock_ms", self.clock)
        kwargs.setdefault("timeouts", FAST)
        return cls(
            genesis=toy.genesis,
            store=store,
            app=toy.app() if app is None else app,
            key=toy.keys[0] if key is FIRST else key,
            guard_dir=directory / "guard" if guard else None,
            snapshot_dir=directory / "snapshots" if snapshots else None,
            **kwargs,
        )

    def close(self, driver):
        driver.store.close()

    def snapshots(self, name="node"):
        directory = self.root / name / "snapshots"
        return sorted(os.listdir(directory)) if directory.is_dir() else []

    def snapshot_path(self, height, name="node"):
        return self.root / name / "snapshots" / f"state-{height:012d}.snap"


@pytest.fixture
def bench(tmp_path):
    made = Bench(tmp_path)
    yield made
    for store in made.stores:
        store.close()


@pytest.fixture(scope="module")
def toy4():
    return Toy()


@pytest.fixture(scope="module")
def toy1():
    return Toy(n=1)


def key_of(toy, public_key):
    return next(k for k in toy.keys if k.public_key == public_key)


def proposer_key(toy, height, round_=0):
    return key_of(toy, toy.validators.proposer(height, round_))


def proposal_for(toy, block, round_=0, key=None):
    key = key or proposer_key(toy, block.header.height, round_)
    return sign_proposal(key, toy.chain_id, block.header.height, round_, block.encode(), block.hash())


def votes_for(toy, vote_type, block, keys, round_=0, height=None, nil=False):
    height = block.header.height if height is None else height
    value_id = None if nil else block.hash()
    return [sign_vote(k, toy.chain_id, vote_type, height, round_, value_id) for k in keys]


def broadcasts(actions):
    return [a.message for a in actions if isinstance(a, Broadcast)]


def decisions(actions):
    return [a.decision for a in actions if isinstance(a, Decide)]


def new_height_timer(actions):
    [timer] = [a for a in actions if isinstance(a, ScheduleTimeout) and a.timeout.step == NEW_HEIGHT]
    return timer


def slot_of(message):
    if isinstance(message, Proposal):
        return (message.proposer, "proposal", message.height, message.round)
    return (message.validator, message.type, message.height, message.round)


def content_of(message):
    if isinstance(message, Proposal):
        return (message.value, message.valid_round)
    return message.value_id


def picture(driver):
    """Everything about where a node's chain and state are."""
    app = driver.app
    return (driver.height, driver.store.tip_hash, app.height, app.last_time_ms, app.state_root,
            dict(app.state.iter_prefix("")))


class Solo:
    """Runs a chain whose one validator decides every height alone."""

    def __init__(self, driver, clock, toy):
        self.driver, self.clock, self.toy = driver, clock, toy
        self.timer = None

    def next(self):
        """Let one height happen: by ``start`` the first time, by the driver's own timer afterwards."""
        if self.timer is None:
            actions = self.driver.start()
        else:
            self.clock.now += self.timer.delay_ms
            actions = self.driver.on_timeout(self.timer.timeout)
        self.timer = new_height_timer(actions)
        return actions

    def grow(self, height):
        """Reach ``height`` with one ``kv_set`` and one ``counter_bump`` in every block."""
        while self.driver.height < height:
            n = self.driver.height
            self.driver.submit_tx(self.toy.kv(f"k{n % 3}", f"value {n}", n))
            self.driver.submit_tx(self.toy.bump("c", n + 1))
            self.next()
            assert self.driver.height == n + 1
        return self


def solo(bench, toy1, height=0, **kwargs):
    made = Solo(bench.driver(toy1, **kwargs), bench.clock, toy1)
    return made.grow(height)


# ==================================================================================
# construction
# ==================================================================================


def test_a_new_driver_waits_at_height_zero(bench, toy4):
    driver = bench.driver(toy4)
    assert driver.height == 0 and driver.core.height == 1 and driver.core.decided is None
    assert driver.genesis is toy4.genesis and driver.app.height == 0
    assert isinstance(driver.mempool, Mempool) and len(driver.mempool) == 0
    assert driver.evidence == () and driver.halted is None
    assert (driver.restored_from, driver.replayed, driver.ignored_snapshots, driver.snapshot_error) == (0, 0, (), None)
    assert bench.snapshots() == []


def test_the_caller_may_bring_its_own_mempool(bench, toy4):
    pool = Mempool(max_txs=2)
    driver = bench.driver(toy4, mempool=pool)
    assert driver.mempool is pool


def test_the_constructor_checks_its_arguments(bench, toy4, tmp_path):
    other = Toy(chain_id="another-chain")
    store = BlockStore(tmp_path / "s", toy4.genesis)
    bench.stores.append(store)
    foreign_store = BlockStore(tmp_path / "f", other.genesis)
    bench.stores.append(foreign_store)
    good = dict(genesis=toy4.genesis, store=store, app=toy4.app(), key=toy4.keys[0], guard_dir=tmp_path / "g",
                clock_ms=Clock(), timeouts=FAST)
    bad = [
        dict(genesis="genesis"),
        dict(genesis=other.genesis),
        dict(store="store"),
        dict(store=foreign_store),
        dict(app="app"),
        dict(app=other.app()),
        dict(key=b"\x01" * 32),
        dict(key="key"),
        dict(mempool=[]),
        dict(clock_ms=START),
        dict(timeouts=(1, 2, 3, 4)),
        dict(snapshot_every=0),
        dict(snapshot_every=True),
        dict(snapshot_every=1.0),
        dict(snapshots_kept=0),
        dict(snapshots_kept=-1),
    ]
    for change in bad:
        with pytest.raises(ChainError):
            ChainDriver(**{**good, **change})
    assert ChainDriver(**good).height == 0


def test_the_sign_guard_file_belongs_to_the_validator(bench, toy4):
    key = proposer_key(toy4, 1)
    driver = bench.driver(toy4, key=key)
    guard = bench.root / "node" / "guard" / f"signguard-{key.public_key.hex()}.json"
    assert not guard.exists()
    driver.start()  # proposes and prevotes
    assert guard.is_file()
    observer = bench.driver(toy4, key=None, name="observer")
    observer.start()
    assert not (bench.root / "observer" / "guard").exists() or os.listdir(bench.root / "observer" / "guard") == []


# ==================================================================================
# one validator among four, fed by hand
# ==================================================================================


def test_a_validator_follows_a_proposal_to_the_commit(bench, toy4):
    proposer = toy4.validators.proposer(1, 0)
    me = next(k for k in toy4.keys if k.public_key != proposer)
    others = [k for k in toy4.keys if k is not me]
    driver = bench.driver(toy4, key=me)
    tx = toy4.kv("a", {"deep": [1, 2]}, 0)
    driver.submit_tx(tx)
    block = toy4.build(toy4.app(), [tx], time_ms=START)

    assert [type(a) for a in driver.start()] == [ScheduleTimeout]  # waits for the proposer
    [prevote] = broadcasts(driver.on_message(proposal_for(toy4, block)))
    assert (prevote.type, prevote.value_id, prevote.validator) == (PREVOTE, block.hash(), me.public_key)
    out = []
    for vote in votes_for(toy4, PREVOTE, block, others):
        out += driver.on_message(vote)
    [precommit] = broadcasts(out)
    assert (precommit.type, precommit.value_id) == (PRECOMMIT, block.hash())
    assert driver.on_message(votes_for(toy4, PRECOMMIT, block, others[:1])[0]) == []
    assert driver.height == 0 and tx.tx_id in driver.mempool

    actions = driver.on_message(votes_for(toy4, PRECOMMIT, block, others[1:2])[0])
    [decision] = decisions(actions)
    assert (decision.height, decision.round, decision.value) == (1, 0, block.encode())
    assert actions[-1] == ScheduleTimeout(Timeout(2, 0, NEW_HEIGHT), INTERVAL)
    # by the time the caller sees the decision the block is stored and applied
    assert driver.height == 1 and driver.store.get_block(1) == block
    assert driver.store.get_commit(1) == decision.commit
    assert driver.app.height == 1 and driver.app.state_root == block.header.state_root
    assert driver.app.state.get("kv/a") == {"deep": [1, 2]}
    assert driver.core.height == 2 and driver.core.decided is None
    # its transactions left the mempool for good
    assert tx.tx_id not in driver.mempool and driver.mempool.was_committed(tx.tx_id)
    with pytest.raises(ValidationError):
        driver.submit_tx(tx)
    assert bench.snapshots() == ["state-000000000001.snap"]


def test_the_proposer_builds_its_block_from_the_mempool_and_drops_what_fails(bench, toy4):
    me = proposer_key(toy4, 1)
    driver = bench.driver(toy4, key=me)
    first = toy4.kv("a", 1, 0)
    rival = toy4.kv("b", 2, 0)  # the same nonce: valid alone, invalid after ``first``
    bump = toy4.bump("c", 1)
    for tx in (first, rival, bump):
        driver.submit_tx(tx)
    assert len(driver.mempool) == 3
    proposal, prevote = broadcasts(driver.start())
    block = Block.decode(proposal.value, max_bytes=SMALL.max_block_bytes)
    assert block.txs == (first, bump)
    assert (block.header.height, block.header.time_ms, block.header.proposer) == (1, START, me.public_key)
    assert block.header.prev_hash == toy4.genesis.hash() and block.last_commit is None
    assert prevote.value_id == block.hash() == driver.value_id(proposal.value)
    # the transaction that failed was dropped, the ones in the proposal wait for the commit
    assert rival.tx_id not in driver.mempool
    assert first.tx_id in driver.mempool and bump.tx_id in driver.mempool
    assert driver.app.height == 0 and len(driver.app.state) == 0  # proposing changes nothing


def test_a_node_without_a_key_proposes_nothing(bench, toy4):
    driver = bench.driver(toy4, key=None)
    assert driver.make_value(1, 0) == b""
    assert broadcasts(driver.start()) == []


def test_no_value_is_made_for_another_height(bench, toy4):
    driver = bench.driver(toy4, key=proposer_key(toy4, 1))
    assert driver.make_value(2, 0) == b"" and driver.make_value(0, 0) == b""
    assert driver.make_value(1, 0) != b""


def test_a_failing_end_block_hook_still_leaves_an_empty_block(bench, toy4):
    app = toy4.app()

    def refuses_big_blocks(state, ctx):
        if (state.get("counter/c") or 0) >= 1:
            raise ValidationError("this hook does not like the counter")

    app.on_end_block(refuses_big_blocks)
    driver = bench.driver(toy4, key=proposer_key(toy4, 1), app=app)
    driver.submit_tx(toy4.bump("c", 1))
    block = Block.decode(driver.make_value(1, 0), max_bytes=SMALL.max_block_bytes)
    assert block.txs == ()


# -- values ----------------------------------------------------------------------------


def test_value_id_is_the_block_hash_of_exactly_one_encoding(bench, toy4):
    driver = bench.driver(toy4)
    block = toy4.build(toy4.app(), [toy4.bump("c", 1), toy4.kv("a", 1, 0)], time_ms=START)
    value = block.encode()
    assert driver.value_id(value) == block.hash()
    assert driver.value_id(value) == block.hash()  # also from the cache
    # other bytes for the same block have no id
    for other in (value + b" ", b" " + value, value.replace(b'{"header":', b'{ "header":', 1), value + b"\n"):
        assert other != value
        assert driver.value_id(other) is None
    for junk in (b"", b"{}", b"null", b"[]", b"\xff\xfe", b'{"header":1}', value[:-1], value[1:], bytes(100)):
        assert driver.value_id(junk) is None
    for not_bytes in (None, 7, "text", bytearray(value), [value], block):
        assert driver.value_id(not_bytes) is None


def test_value_id_refuses_a_body_that_does_not_match_the_header(bench, toy4):
    driver = bench.driver(toy4)
    ref = toy4.app()
    first = toy4.extend(ref, [toy4.bump("c", 1)])
    second = toy4.build(ref, [toy4.bump("c", 2), toy4.bump("d", 1)], prev=first)
    assert driver.value_id(second.encode()) == second.hash()
    # the header hash does not cover the body directly, so each of these has the same block hash
    fewer = Block(second.header, second.txs[:1], second.last_commit)
    swapped = Block(second.header, second.txs[::-1], second.last_commit)
    other_commit = Block(second.header, second.txs, toy4.commit_for(first[0], signers=toy4.keys[:3]))
    no_commit = Block(second.header, second.txs, None)
    for forged in (fewer, swapped, other_commit, no_commit):
        assert forged.hash() == second.hash() and forged.encode() != second.encode()
        assert driver.value_id(forged.encode()) is None
        assert driver.validate_value(2, 0, forged.encode()) is False


def test_value_id_refuses_a_block_over_the_size_limit(bench):
    toy = Toy()
    driver = bench.driver(toy)
    txs = [toy.kv(f"k{i}", "x" * 700, i) for i in range(70)]
    block = make_block(
        chain_id=CHAIN, height=1, time_ms=START, prev_hash=toy.genesis.hash(), txs=txs, state_root=bytes(32),
        validators_hash=toy.genesis.validators_hash, proposer=toy.keys[0].public_key, last_commit=None,
    )
    assert len(block.encode()) > SMALL.max_block_bytes
    assert driver.value_id(block.encode()) is None
    smaller = make_block(
        chain_id=CHAIN, height=1, time_ms=START, prev_hash=toy.genesis.hash(), txs=txs[:10], state_root=bytes(32),
        validators_hash=toy.genesis.validators_hash, proposer=toy.keys[0].public_key, last_commit=None,
    )
    assert driver.value_id(smaller.encode()) == smaller.hash()


def test_validate_value_accepts_only_the_next_valid_block(bench, toy4):
    driver = bench.driver(toy4)
    ref = toy4.app()
    good = toy4.build(ref, [toy4.kv("a", 1, 0), toy4.bump("c", 1)], time_ms=START)
    value = good.encode()
    assert driver.validate_value(1, 0, value) is True
    assert driver.validate_value(1, 7, value) is True  # any round
    assert driver.validate_value(2, 0, value) is False  # not the height consensus asks about
    assert driver.validate_value(0, 0, value) is False

    cases = {
        "a transaction its handler rejects": rebody(good, [toy4.kv("a", 1, 0, signer=toy4.stranger)]),
        "a replayed transaction": rebody(good, [toy4.bump("c", 1), toy4.kv("a", 1, 0), toy4.kv("a", 2, 0)]),
        "a wrong state root": reheader(good, state_root=bytes(32)),
        "the state root of other transactions": rebody(good, [toy4.kv("a", 1, 0)]),
        "another previous block": reheader(good, prev_hash=bytes(32)),
        "another chain": reheader(good, chain_id="other-chain"),
        "another validator set": reheader(good, validators_hash=bytes(32)),
        "a proposer who is no validator": reheader(good, proposer=toy4.stranger.public_key),
        "a later height": reheader(good, height=2),
    }
    for why, block in cases.items():
        assert driver.value_id(block.encode()) == block.hash(), why  # well formed, so consensus can vote nil on it
        assert driver.validate_value(block.header.height, 0, block.encode()) is False, why
    for junk in (b"", b"{}", value + b" ", value[:-2], None, 5, "x"):
        assert driver.validate_value(1, 0, junk) is False
    for height, round_ in ((None, 0), ("1", 0), (1.0, 0), (True, 0)):
        assert driver.validate_value(height, round_, value) in (False, True)  # never raises
    assert driver.app.height == 0 and len(driver.app.state) == 0 and driver.height == 0  # nothing was changed


def test_validate_value_checks_the_height_against_the_chain(bench, toy4):
    driver = bench.driver(toy4)
    ref = toy4.app()
    first = toy4.extend(ref, [toy4.bump("c", 1)])
    second = toy4.build(ref, [toy4.bump("c", 2)], prev=first)
    assert driver.validate_value(2, 0, second.encode()) is False  # block 1 is not here yet
    driver.on_block(*first)
    assert driver.validate_value(2, 0, second.encode()) is True
    assert driver.validate_value(1, 0, first[0].encode()) is False  # the past is not voted on again
    driver.on_block(second, toy4.commit_for(second))
    assert driver.validate_value(2, 0, second.encode()) is False


def test_validate_value_never_raises_on_damaged_blocks(bench, toy4):
    driver = bench.driver(toy4)
    block = toy4.build(toy4.app(), [toy4.kv("a", "value", 0), toy4.bump("c", 1)], time_ms=START)
    value = block.encode()
    rng = random.Random(7)
    accepted = 0
    for _ in range(400):
        damaged = bytearray(value)
        for _ in range(rng.randint(1, 3)):
            kind = rng.randrange(3)
            position = rng.randrange(len(damaged))
            if kind == 0:
                damaged[position] ^= 1 << rng.randrange(8)
            elif kind == 1:
                del damaged[position]
            else:
                damaged.insert(position, rng.randrange(256))
        damaged = bytes(damaged)
        identifier = driver.value_id(damaged)
        assert identifier is None or (isinstance(identifier, bytes) and len(identifier) == 32)
        verdict = driver.validate_value(1, 0, damaged)
        assert verdict is False or damaged == value
        accepted += verdict
    assert accepted <= 1


# -- block time ------------------------------------------------------------------------


def test_block_time_is_the_clock_but_always_after_the_previous_block(bench, toy4):
    driver = bench.driver(toy4, key=proposer_key(toy4, 1))

    def proposed_time():
        return Block.decode(driver.make_value(1, 0), max_bytes=SMALL.max_block_bytes).header.time_ms

    assert proposed_time() == START
    bench.clock.now = START + 12_345
    assert proposed_time() == START + 12_345
    bench.clock.now = GENESIS_TIME + 1
    assert proposed_time() == GENESIS_TIME + 1
    for behind in (GENESIS_TIME, GENESIS_TIME - 1, 0):  # a clock that is behind the chain
        bench.clock.now = behind
        assert proposed_time() == GENESIS_TIME + 1


def test_block_time_follows_a_block_from_the_future(bench, toy4):
    # the last block is ahead of this node's clock (within the drift): the next one still moves forward
    ref = toy4.app()
    first = toy4.extend(ref, [], time_ms=START + 5000)
    me = proposer_key(toy4, 2)
    driver = bench.driver(toy4, key=me)
    driver.on_block(*first)
    proposal = broadcasts(driver.start())[0]
    block = Block.decode(proposal.value, max_bytes=SMALL.max_block_bytes)
    assert block.header.time_ms == START + 5001
    assert driver.validate_value(2, 0, proposal.value) is True


@pytest.mark.parametrize("reading", [None, "now", 1.5, -1, True, 2**53])
def test_a_broken_clock_means_no_proposal(bench, toy4, reading):
    driver = bench.driver(toy4, key=proposer_key(toy4, 1), clock_ms=lambda: reading)
    assert driver.make_value(1, 0) == b""
    actions = driver.start()
    assert broadcasts(actions) == []  # nothing is proposed; the round times out like any other
    assert [a.timeout.step for a in actions if isinstance(a, ScheduleTimeout)] == ["propose"]
    block = toy4.build(toy4.app(), [], time_ms=GENESIS_TIME + 1)
    assert driver.validate_value(1, 0, block.encode()) is False  # and nothing can be judged


def test_a_block_too_far_ahead_of_the_clock_is_refused(bench, toy4):
    driver = bench.driver(toy4)
    ref = toy4.app()

    def verdict(time_ms):
        return driver.validate_value(1, 0, toy4.build(ref, [], time_ms=time_ms).encode())

    assert verdict(START + DRIFT) is True
    assert verdict(START + DRIFT + 1) is False
    assert verdict(START + 10 * DRIFT) is False
    assert verdict(START - 30_000) is True  # an old time is fine as long as it is after the previous block
    assert verdict(GENESIS_TIME + 1) is True
    bench.clock.now += 1
    assert verdict(START + DRIFT + 1) is True


def test_a_block_not_after_the_previous_block_is_refused(bench, toy4):
    driver = bench.driver(toy4)
    ref = toy4.app()
    first = toy4.extend(ref, [], time_ms=START)
    driver.on_block(*first)
    good = toy4.build(ref, [], prev=first, time_ms=START + 1)
    assert driver.validate_value(2, 0, good.encode()) is True
    for time_ms in (START, START - 1, GENESIS_TIME):
        block = reheader(good, time_ms=time_ms)
        assert driver.value_id(block.encode()) == block.hash()
        assert driver.validate_value(2, 0, block.encode()) is False


# -- transactions ------------------------------------------------------------------------


def test_submit_tx_validates_against_the_committed_state(bench, toy4):
    driver = bench.driver(toy4)
    good = toy4.kv("a", 1, 0)
    driver.submit_tx(good)
    driver.submit_tx(good)  # already waiting: nothing happens
    assert len(driver.mempool) == 1 and good.tx_id in driver.mempool
    invalid = {
        "wrong nonce": toy4.kv("a", 1, 5),
        "not an administrator": toy4.kv("a", 1, 0, signer=toy4.stranger),
        "another chain": toy4.kv("a", 1, 0, chain_id="other-chain"),
        "not the next counter value": toy4.bump("c", 2),
        "too large": toy4.kv("a", "x" * 2000, 0),
    }
    for why, tx in invalid.items():
        with pytest.raises(ValidationError):
            driver.submit_tx(tx)
        assert tx.tx_id not in driver.mempool, why
    for junk in (None, b"bytes", good.to_obj(), good.encode()):
        with pytest.raises(ValidationError):
            driver.submit_tx(junk)
    assert len(driver.mempool) == 1


def test_submit_tx_sees_what_blocks_changed(bench, toy4):
    driver = bench.driver(toy4)
    ref = toy4.app()
    committed = toy4.kv("a", 1, 0)
    later = toy4.kv("a", 2, 1)
    with pytest.raises(ValidationError):
        driver.submit_tx(later)  # its nonce is not valid yet
    driver.submit_tx(committed)
    driver.on_block(*toy4.extend(ref, [committed]))
    assert len(driver.mempool) == 0
    with pytest.raises(ValidationError) as caught:
        driver.submit_tx(committed)
    assert not isinstance(caught.value, MempoolFull)
    with pytest.raises(ValidationError):
        driver.submit_tx(toy4.kv("b", 9, 0))  # a replay of the nonce with other content
    driver.submit_tx(later)
    assert later.tx_id in driver.mempool


def test_submit_tx_reports_a_full_mempool(bench, toy4):
    driver = bench.driver(toy4, mempool=Mempool(max_txs=2))
    driver.submit_tx(toy4.bump("a", 1))
    driver.submit_tx(toy4.bump("b", 1))
    with pytest.raises(MempoolFull):
        driver.submit_tx(toy4.bump("c", 1))
    driver.submit_tx(toy4.bump("a", 1))  # one that is already waiting is still fine
    with pytest.raises(ValidationError) as caught:
        driver.submit_tx(toy4.bump("d", 5))  # full and invalid: full is reported without running anything
    assert isinstance(caught.value, MempoolFull)
    assert len(driver.mempool) == 2


def test_transactions_of_a_block_from_a_peer_leave_the_mempool(bench, toy4):
    driver = bench.driver(toy4)
    mine, theirs, unrelated = toy4.bump("c", 1), toy4.kv("a", 1, 0), toy4.bump("d", 1)
    driver.submit_tx(mine)
    driver.submit_tx(unrelated)
    driver.on_block(*toy4.extend(toy4.app(), [theirs, mine]))
    assert [tx.tx_id for tx in driver.mempool.take(10, 1 << 20)] == [unrelated.tx_id]
    assert driver.mempool.was_committed(mine.tx_id) and driver.mempool.was_committed(theirs.tx_id)


# -- blocks from peers ----------------------------------------------------------------------


def reference_chain(toy, length):
    ref = toy.app()
    return toy.chain(ref, [[toy.kv(f"k{n}", n, n), toy.bump("c", n + 1)] for n in range(length)])


def test_on_block_takes_the_next_final_block(bench, toy4):
    chain = reference_chain(toy4, 4)
    driver = bench.driver(toy4)
    driver.start()
    for height, (block, commit) in enumerate(chain, start=1):
        actions = driver.on_block(block, commit)
        assert [type(a) for a in actions] == [ScheduleTimeout]
        assert actions[0].timeout == Timeout(height + 1, 0, NEW_HEIGHT)
        assert driver.height == height == driver.app.height
        assert driver.store.get_block(height) == block and driver.store.get_commit(height) == commit
        assert driver.app.state_root == block.header.state_root
        assert driver.core.height == height + 1
    assert driver.app.state.get("counter/c") == 4 and driver.app.state.get("meta/blocks") == 4
    assert driver.halted is None


def test_on_block_ignores_the_past_and_refuses_gaps(bench, toy4):
    chain = reference_chain(toy4, 4)
    driver = bench.driver(toy4)
    with pytest.raises(ChainError):
        driver.on_block(*chain[1])  # block 2 before block 1
    with pytest.raises(ChainError):
        driver.on_block(*chain[3])
    assert driver.height == 0
    driver.on_block(*chain[0])
    driver.on_block(*chain[1])
    before = picture(driver)
    for old in chain[:2]:
        assert driver.on_block(*old) == []
    forged_old = reheader(chain[0][0], state_root=bytes(32))
    assert driver.on_block(forged_old, chain[0][1]) == []  # not even looked at
    with pytest.raises(ChainError):
        driver.on_block(*chain[3])
    assert picture(driver) == before and driver.halted is None
    driver.on_block(*chain[2])
    driver.on_block(*chain[3])
    assert driver.height == 4


def test_on_block_refuses_what_is_not_final(bench, toy4):
    chain = reference_chain(toy4, 2)
    block, commit = chain[0]
    driver = bench.driver(toy4)
    other = toy4.build(toy4.app(), [], time_ms=START)
    bad_commits = {
        "too few signatures": toy4.commit_for(block, signers=toy4.keys[:2]),
        "a commit for another block": toy4.commit_for(other),
        "a commit for another height": dataclasses.replace(commit, height=2),
        "a commit of another round than signed": dataclasses.replace(commit, round=1),
        "signatures by strangers": toy4.commit_for(block, signers=[toy4.admin, toy4.admin2, toy4.stranger]),
        "no commit": None,
        "not a commit": "commit",
    }
    for why, bad in bad_commits.items():
        with pytest.raises(ChainError):
            driver.on_block(block, bad)
        assert driver.height == 0 and driver.halted is None, why
    for junk in (None, b"block", block.encode(), block.header):
        with pytest.raises(ChainError):
            driver.on_block(junk, commit)
    exactly_enough = toy4.commit_for(block, signers=toy4.keys[1:])
    driver.on_block(block, exactly_enough)
    assert driver.height == 1


def test_on_block_refuses_a_committed_block_the_application_rejects(bench, toy4):
    # More than two thirds of the validators sign a block that breaks the rules.  A commit proves
    # agreement, not validity: this node must not store or apply it, and it stays usable.
    ref = toy4.app()
    good = toy4.build(ref, [toy4.kv("a", 1, 0)], time_ms=START)
    cases = [
        reheader(good, state_root=bytes(32)),
        rebody(good, [toy4.kv("a", 1, 0, signer=toy4.stranger)]),
        rebody(good, [toy4.bump("c", 7)]),
        reheader(good, time_ms=GENESIS_TIME),
    ]
    driver = bench.driver(toy4)
    for bad in cases:
        with pytest.raises(ChainError):
            driver.on_block(bad, toy4.commit_for(bad))
        assert driver.height == 0 and driver.app.height == 0 and len(driver.app.state) == 0
        assert driver.store.height == 0 and driver.halted is None
    assert bench.snapshots() == []
    driver.on_block(good, toy4.commit_for(good))
    assert driver.height == 1 and driver.app.state.get("kv/a") == 1


def test_on_block_checks_the_commit_before_it_executes_anything(bench, toy4, monkeypatch):
    block, commit = toy4.extend(toy4.app(), [toy4.bump("c", 1)], time_ms=START)
    driver = bench.driver(toy4)
    executed = []
    real = driver.app.validate_block

    def watched(block, **kwargs):
        executed.append(block)
        return real(block, **kwargs)

    monkeypatch.setattr(driver.app, "validate_block", watched)
    for bad in (toy4.commit_for(block, signers=toy4.keys[:2]), None, dataclasses.replace(commit, round=3)):
        with pytest.raises(ChainError):
            driver.on_block(block, bad)
    assert executed == []  # a block nobody finalised costs a few signature checks, not an execution
    driver.on_block(block, commit)
    assert executed == [block] and driver.height == 1


def test_a_block_is_not_stored_when_the_application_rejects_it(bench, toy4, monkeypatch):
    # the check that keeps bad blocks out of the store is the application's, made before the append
    driver = bench.driver(toy4)
    bad = reheader(toy4.build(toy4.app(), [], time_ms=START), state_root=bytes(32))
    appended = []
    monkeypatch.setattr(driver.store, "append", lambda block, commit: appended.append(block))
    with pytest.raises(ChainError):
        driver.on_block(bad, toy4.commit_for(bad))
    assert appended == []


# -- the timer between heights ------------------------------------------------------------------


@pytest.mark.parametrize(
    "clock_after_block, delay",
    [(0, INTERVAL), (40, INTERVAL - 40), (INTERVAL - 1, 1), (INTERVAL, 0), (5000, 0), (-300, INTERVAL), (-1, INTERVAL)],
)
def test_the_next_height_starts_one_interval_after_the_block(bench, toy4, clock_after_block, delay):
    block, commit = toy4.extend(toy4.app(), [], time_ms=START)
    driver = bench.driver(toy4)
    bench.clock.now = START + clock_after_block
    assert driver.on_block(block, commit) == [ScheduleTimeout(Timeout(2, 0, NEW_HEIGHT), delay)]


def test_the_next_height_waits_a_full_interval_when_the_clock_is_broken(bench, toy4):
    block, commit = toy4.extend(toy4.app(), [], time_ms=START)
    readings = iter([START, START, START])
    driver = bench.driver(toy4, clock_ms=lambda: next(readings, "broken"))
    while next(readings, None) is not None:
        pass
    assert driver.on_block(block, commit) == [ScheduleTimeout(Timeout(2, 0, NEW_HEIGHT), INTERVAL)]


def test_the_new_height_timer_starts_the_height_once(bench, toy4):
    chain = reference_chain(toy4, 2)
    me = proposer_key(toy4, 2)
    driver = bench.driver(toy4, key=me)
    [timer] = driver.on_block(*chain[0])
    assert driver.core.height == 2 and broadcasts(driver.on_timeout(Timeout(3, 0, NEW_HEIGHT))) == []
    assert driver.on_timeout(Timeout(1, 0, NEW_HEIGHT)) == []  # a height that was reached another way
    actions = driver.on_timeout(timer.timeout)
    proposal = broadcasts(actions)[0]
    assert isinstance(proposal, Proposal) and (proposal.height, proposal.round) == (2, 0)
    assert driver.on_timeout(timer.timeout) == []  # delivered twice: nothing more
    assert driver.start() == []  # already running
    for junk in (None, "timeout", (2, 0, NEW_HEIGHT), Timeout(2, 0, "no such step"), Timeout(2, 5, "prevote")):
        assert driver.on_timeout(junk) == []
    assert driver.height == 1


def test_a_stale_new_height_timer_does_not_start_a_later_height(bench, toy4):
    chain = reference_chain(toy4, 3)
    driver = bench.driver(toy4, key=proposer_key(toy4, 3))
    [first] = driver.on_block(*chain[0])
    [second] = driver.on_block(*chain[1])  # caught up further before the timer fired
    assert driver.on_timeout(first.timeout) == []
    assert broadcasts(driver.on_timeout(second.timeout)) != []


def test_round_timeouts_reach_the_core(bench, toy4):
    me = next(k for k in toy4.keys if k.public_key != toy4.validators.proposer(1, 0))
    driver = bench.driver(toy4, key=me)
    [wait] = driver.start()
    assert wait == ScheduleTimeout(Timeout(1, 0, "propose"), FAST.propose_ms)
    [nil_prevote] = broadcasts(driver.on_timeout(wait.timeout))
    assert (nil_prevote.type, nil_prevote.value_id, nil_prevote.round) == (PREVOTE, None, 0)


# -- messages -----------------------------------------------------------------------------------


def test_messages_for_the_next_height_wait_until_it_starts(bench, toy4):
    (b1, c1), (b2, c2) = reference_chain(toy4, 2)
    me = next(k for k in toy4.keys if k.public_key != toy4.validators.proposer(2, 0))
    others = [k for k in toy4.keys if k is not me]
    driver = bench.driver(toy4, key=me)
    driver.start()
    early = [proposal_for(toy4, b2)] + votes_for(toy4, PREVOTE, b2, others) + votes_for(toy4, PRECOMMIT, b2, others)
    for message in early:
        assert driver.on_message(message) == []
    assert driver.height == 0 and driver.core.height == 1 and driver.core.messages() == ()
    [timer] = driver.on_block(b1, c1)
    assert driver.core.height == 2 and set(driver.core.messages()) == set(early)
    assert driver.height == 1  # nothing happens before the height is started
    actions = driver.on_timeout(timer.timeout)
    [decision] = decisions(actions)
    assert decision.value == b2.encode() and driver.height == 2
    assert driver.store.get_block(2) == b2


def test_messages_for_other_heights_are_dropped(bench, toy4):
    chain = reference_chain(toy4, 4)
    me = toy4.keys[0]
    others = toy4.keys[1:]
    driver = bench.driver(toy4, key=me)
    driver.on_block(*chain[0])
    driver.on_block(*chain[1])  # now deciding height 3
    assert driver.core.height == 3
    far = [proposal_for(toy4, chain[3][0])] + votes_for(toy4, PRECOMMIT, chain[3][0], others)  # height 4 is kept
    for message in far:
        assert driver.on_message(message) == []
    old = votes_for(toy4, PRECOMMIT, chain[1][0], others) + [proposal_for(toy4, chain[0][0])]
    too_far = votes_for(toy4, PREVOTE, chain[3][0], others, height=5) + votes_for(toy4, PREVOTE, None, others, height=99, nil=True)
    for message in old + too_far:
        assert driver.on_message(message) == []
    assert driver.core.messages() == ()
    driver.on_block(*chain[2])
    assert set(driver.core.messages()) == set(far)  # only the next height's were kept


def test_junk_messages_are_ignored(bench, toy4):
    driver = bench.driver(toy4)
    driver.start()
    block = toy4.build(toy4.app(), [], time_ms=START)
    good = votes_for(toy4, PREVOTE, block, toy4.keys[1:2])[0]
    junk = [
        None, b"vote", "proposal", 7, {"height": 1}, good.to_obj(),
        dataclasses.replace(good, height=True), dataclasses.replace(good, height="1"),
        dataclasses.replace(good, height=1.0), dataclasses.replace(good, height=None),
        dataclasses.replace(good, signature=bytes(64)), dataclasses.replace(good, validator=toy4.stranger.public_key),
        dataclasses.replace(good, value_id=b"short"), dataclasses.replace(good, round=-1),
        dataclasses.replace(proposal_for(toy4, block), value=b"not a block"),
        dataclasses.replace(proposal_for(toy4, block), signature=bytes(64)),
        sign_proposal(toy4.stranger, CHAIN, 1, 0, block.encode(), block.hash()),
    ]
    for message in junk:
        assert driver.on_message(message) == []
    assert driver.core.messages() == () and driver.evidence == ()
    assert driver.on_message(good) == [] and driver.core.messages() == (good,)


def test_evidence_of_double_voting_is_kept_across_heights(bench, toy4, monkeypatch):
    chain = reference_chain(toy4, 3)
    driver = bench.driver(toy4, key=toy4.keys[0])
    driver.start()
    cheat1, cheat2 = toy4.keys[1], toy4.keys[2]
    for vote in votes_for(toy4, PREVOTE, chain[0][0], [cheat1]) + votes_for(toy4, PREVOTE, None, [cheat1], height=1, nil=True):
        driver.on_message(vote)
    [first] = driver.evidence
    assert first.validator == cheat1.public_key and verify_evidence(first, toy4.validators, CHAIN)
    # also from messages that arrive for the next height before it starts
    for vote in votes_for(toy4, PRECOMMIT, chain[1][0], [cheat2]) + votes_for(toy4, PRECOMMIT, None, [cheat2], height=2, nil=True):
        driver.on_message(vote)
    assert [e.validator for e in driver.evidence] == [cheat1.public_key, cheat2.public_key]
    driver.on_block(*chain[0])
    driver.on_block(*chain[1])
    assert [e.validator for e in driver.evidence] == [cheat1.public_key, cheat2.public_key]
    assert all(verify_evidence(e, toy4.validators, CHAIN) for e in driver.evidence)
    monkeypatch.setattr(driver_module, "MAX_EVIDENCE_KEPT", 1)
    driver.on_block(*chain[2])
    assert [e.validator for e in driver.evidence] == [cheat2.public_key]  # bounded: the oldest goes first


# -- failures -----------------------------------------------------------------------------------


def decide_by_hand(toy, driver, me, block):
    """Feed ``driver`` everything it needs to decide ``block`` itself; returns the last message, undelivered."""
    others = [k for k in toy.keys if k is not me]
    driver.on_message(proposal_for(toy, block))
    for vote in votes_for(toy, PREVOTE, block, others) + votes_for(toy, PRECOMMIT, block, others[:1]):
        driver.on_message(vote)
    return votes_for(toy, PRECOMMIT, block, others[1:2])[0]


def test_the_driver_halts_when_its_own_decision_cannot_be_stored(bench, toy4, monkeypatch):
    me = next(k for k in toy4.keys if k.public_key != toy4.validators.proposer(1, 0))
    driver = bench.driver(toy4, key=me)
    driver.start()
    block = toy4.build(toy4.app(), [toy4.bump("c", 1)], time_ms=START)
    last = decide_by_hand(toy4, driver, me, block)
    real_append = driver.store.append

    def full_disk(block, commit):
        raise StorageError("no space left on device")

    monkeypatch.setattr(driver.store, "append", full_disk)
    with pytest.raises(StorageError):
        driver.on_message(last)
    assert driver.halted is not None and "block 1" in driver.halted
    assert driver.height == 0 and driver.app.height == 0
    assert driver.unstored is not None and driver.unstored[0] == block
    for call in (
        driver.start,
        lambda: driver.on_message(last),
        lambda: driver.on_timeout(Timeout(1, 0, "propose")),
        lambda: driver.on_block(block, toy4.commit_for(block)),
    ):
        with pytest.raises(ChainError):
            call()
    monkeypatch.setattr(driver.store, "append", real_append)
    with pytest.raises(ChainError):
        driver.on_block(block, toy4.commit_for(block))  # this object stays halted
    # a new driver over the same directories carries on; nothing was lost
    bench.close(driver)
    again = bench.driver(toy4, key=me)
    again.on_block(block, toy4.commit_for(block))
    assert again.height == 1 and again.halted is None and again.app.state.get("counter/c") == 1


def test_the_driver_halts_when_a_stored_block_cannot_be_applied(bench, toy4, monkeypatch):
    block, commit = toy4.extend(toy4.app(), [toy4.bump("c", 1)], time_ms=START)
    driver = bench.driver(toy4)

    def broken(block):
        raise ChainError("the application broke")

    monkeypatch.setattr(driver.app, "apply_block", broken)
    with pytest.raises(ChainError):
        driver.on_block(block, commit)
    assert driver.halted is not None and driver.store.height == 1  # the store has it, the state does not
    assert driver.unstored is None
    with pytest.raises(ChainError):
        driver.start()
    bench.close(driver)
    again = bench.driver(toy4)
    assert (again.height, again.app.height, again.replayed) == (1, 1, 1)
    assert again.app.state.get("counter/c") == 1


def test_a_storage_failure_on_a_block_from_a_peer_also_halts(bench, toy4, monkeypatch):
    block, commit = toy4.extend(toy4.app(), [], time_ms=START)
    driver = bench.driver(toy4)

    def failing(block, commit):
        raise StorageError("input/output error")

    monkeypatch.setattr(driver.store, "append", failing)
    with pytest.raises(StorageError):
        driver.on_block(block, commit)
    assert driver.halted is not None and driver.unstored == (block, commit)


# ==================================================================================
# a chain with one validator: heights, snapshots and restarts
# ==================================================================================


def test_a_single_validator_decides_one_height_per_call(bench, toy1):
    driver = bench.driver(toy1)
    driver.submit_tx(toy1.kv("a", 1, 0))
    actions = driver.start()
    assert [type(m) for m in broadcasts(actions)] == [Proposal, Vote, Vote]
    assert len(decisions(actions)) == 1 and driver.height == 1  # and it returned
    timer = new_height_timer(actions)
    assert actions[-1] is timer and timer == ScheduleTimeout(Timeout(2, 0, NEW_HEIGHT), INTERVAL)
    assert driver.core.height == 2 and driver.core.decided is None and driver.core.messages() == ()
    bench.clock.now += timer.delay_ms
    actions = driver.on_timeout(timer.timeout)
    assert len(decisions(actions)) == 1 and driver.height == 2
    actions = driver.start()  # "now" instead of waiting for the timer
    assert len(decisions(actions)) == 1 and driver.height == 3
    assert driver.on_timeout(timer.timeout) == [] and driver.height == 3  # the old timer is stale
    assert driver.app.state.get("kv/a") == 1 and driver.app.state.get("meta/blocks") == 3


def test_a_single_validator_chain_keeps_the_block_interval(bench, toy1):
    run = solo(bench, toy1, 6)
    times = [block.header.time_ms for block, _ in run.driver.store.iter_blocks()]
    assert times == [START + n * INTERVAL for n in range(6)]
    commits = [commit for _, commit in run.driver.store.iter_blocks()]
    assert [c.round for c in commits] == [0] * 6
    blocks = [block for block, _ in run.driver.store.iter_blocks()]
    assert [len(b.txs) for b in blocks] == [2] * 6
    assert blocks[3].last_commit == commits[2]
    assert run.driver.app.state.get("counter/c") == 6


def test_a_snapshot_is_written_after_every_block_and_old_ones_go(bench, toy1):
    run = solo(bench, toy1)
    seen = []
    for height in range(1, 6):
        run.grow(height)
        seen.append(bench.snapshots())
    assert seen[0] == ["state-000000000001.snap"]
    assert seen[1] == ["state-000000000001.snap", "state-000000000002.snap"]
    assert seen[4] == ["state-000000000004.snap", "state-000000000005.snap"]
    newest = State.from_snapshot(bench.snapshot_path(5).read_bytes())
    assert newest.root() == run.driver.app.state_root == run.driver.store.get_block(5).header.state_root
    older = State.from_snapshot(bench.snapshot_path(4).read_bytes())
    assert older.root() == run.driver.store.get_block(4).header.state_root
    assert run.driver.snapshot_error is None


def test_snapshot_every_and_snapshots_kept(bench, toy1):
    run = solo(bench, toy1, 7, snapshot_every=3, snapshots_kept=1)
    assert bench.snapshots() == ["state-000000000006.snap"]
    run.grow(9)
    assert bench.snapshots() == ["state-000000000009.snap"]
    other = solo(bench, toy1, 5, name="other", snapshot_every=2, snapshots_kept=5)
    assert bench.snapshots("other") == ["state-000000000002.snap", "state-000000000004.snap"]
    assert other.driver.height == 5


def test_no_snapshot_directory_means_no_snapshots(bench, toy1):
    run = solo(bench, toy1, 3, snapshots=False)
    assert not (bench.root / "node" / "snapshots").exists()
    assert run.driver.snapshot_error is None


def test_a_failed_snapshot_does_not_stop_the_chain(bench, toy1):
    run = solo(bench, toy1, 2)
    directory = bench.root / "node" / "snapshots"
    shutil.rmtree(directory)
    directory.write_text("in the way")
    run.grow(4)
    assert run.driver.height == 4 and run.driver.halted is None
    assert run.driver.snapshot_error is not None
    directory.unlink()
    directory.mkdir()
    (directory / "state-000000000002.snap.0123456789abcdef.tmp").write_bytes(b"left by a crash")
    (directory / "notes.txt").write_text("someone else's file")
    run.grow(5)
    assert run.driver.snapshot_error is None
    assert bench.snapshots() == ["notes.txt", "state-000000000005.snap"]


def restart(bench, toy1, run, **kwargs):
    """Close the node and build a new driver over its directories."""
    bench.close(run.driver)
    return Solo(bench.driver(toy1, **kwargs), bench.clock, toy1)


def fail_the_next_append(monkeypatch, driver):
    def full_disk(block, commit):
        raise StorageError("no space left on device")

    monkeypatch.setattr(driver.store, "append", full_disk)


def test_a_lone_validator_can_be_handed_the_block_it_could_not_store(bench, toy1, monkeypatch):
    run = solo(bench, toy1, 2)
    assert run.driver.unstored is None
    run.driver.submit_tx(toy1.kv("k2", "value 2", 2))
    run.driver.submit_tx(toy1.bump("c", 3))
    fail_the_next_append(monkeypatch, run.driver)
    with pytest.raises(StorageError):
        run.next()
    assert run.driver.halted is not None and run.driver.height == 2
    block, commit = run.driver.unstored
    assert block.header.height == 3 and commit.block_hash == block.hash()
    again = restart(bench, toy1, run)
    assert again.driver.height == 2 and again.driver.unstored is None
    again.driver.on_block(block, commit)  # the decision survives in memory and is final
    assert again.driver.height == 3 and again.driver.app.state.get("counter/c") == 3
    again.grow(6)  # and the chain goes on
    assert again.driver.store.get_block(3) == block


# This was a strict xfail until the driver ran consensus over a write-ahead log: with the sign guard
# alone the restarted validator knew that it had precommitted but not what, and never decided again.
def test_a_lone_validator_recovers_after_dying_between_its_precommit_and_the_store(bench, toy1, monkeypatch):
    run = solo(bench, toy1, 2)
    fail_the_next_append(monkeypatch, run.driver)  # the process "dies" here: the decision exists only in memory
    with pytest.raises(StorageError):
        run.next()
    again = restart(bench, toy1, run)
    waiting = [a for a in again.driver.start() if isinstance(a, ScheduleTimeout)]
    for _ in range(200):  # many rounds of timeouts
        if again.driver.height > 2 or not waiting:
            break
        timer = waiting.pop(0)
        bench.clock.now += timer.delay_ms
        waiting += [a for a in again.driver.on_timeout(timer.timeout) if isinstance(a, ScheduleTimeout)]
    assert again.driver.height == 3


def test_restart_restores_the_newest_snapshot(bench, toy1):
    run = solo(bench, toy1, 6)
    before = picture(run.driver)
    again = restart(bench, toy1, run)
    assert (again.driver.restored_from, again.driver.replayed, again.driver.ignored_snapshots) == (6, 0, ())
    assert picture(again.driver) == before
    assert again.driver.app.last_block_hash == again.driver.store.tip_hash
    assert again.driver.core.height == 7
    again.grow(9)  # and the chain goes on, on top of the restored state
    assert again.driver.app.state.get("counter/c") == 9
    assert again.driver.store.get_block(7).header.prev_hash == before[1]


def test_restart_replays_the_blocks_after_the_snapshot(bench, toy1):
    run = solo(bench, toy1, 7, snapshot_every=4)
    assert bench.snapshots() == ["state-000000000004.snap"]
    before = picture(run.driver)
    again = restart(bench, toy1, run, snapshot_every=4)
    assert (again.driver.restored_from, again.driver.replayed) == (4, 3)
    assert picture(again.driver) == before
    again.grow(8)
    assert bench.snapshots() == ["state-000000000004.snap", "state-000000000008.snap"]


def test_restart_without_a_snapshot_replays_from_genesis(bench, toy1):
    run = solo(bench, toy1, 6)
    before = picture(run.driver)
    shutil.rmtree(bench.root / "node" / "snapshots")
    again = restart(bench, toy1, run)
    assert (again.driver.restored_from, again.driver.replayed, again.driver.ignored_snapshots) == (0, 6, ())
    assert picture(again.driver) == before
    never = restart(bench, toy1, again, snapshots=False)
    assert (never.driver.restored_from, never.driver.replayed) == (0, 6)
    assert picture(never.driver) == before
    never.grow(8)
    assert never.driver.app.state.get("counter/c") == 8


def flip_a_byte(path, position=-3):
    data = bytearray(path.read_bytes())
    data[position] ^= 0x01
    path.write_bytes(bytes(data))


def test_restart_ignores_a_damaged_snapshot(bench, toy1):
    run = solo(bench, toy1, 6)
    before = picture(run.driver)
    flip_a_byte(bench.snapshot_path(6))
    again = restart(bench, toy1, run)
    assert again.driver.ignored_snapshots == (6,)
    assert (again.driver.restored_from, again.driver.replayed) == (5, 1)  # the one before it was good
    assert picture(again.driver) == before
    # both damaged, in different ways: everything is replayed
    bench.snapshot_path(6).write_bytes(bench.snapshot_path(6).read_bytes()[:-7])
    bench.snapshot_path(5).write_bytes(b"")
    third = restart(bench, toy1, again)
    assert third.driver.ignored_snapshots == (6, 5)
    assert (third.driver.restored_from, third.driver.replayed) == (0, 6)
    assert picture(third.driver) == before
    third.grow(7)
    assert bench.snapshots() == ["state-000000000006.snap", "state-000000000007.snap"]
    assert State.from_snapshot(bench.snapshot_path(7).read_bytes()).root() == third.driver.app.state_root


def test_restart_never_trusts_a_well_formed_snapshot_of_another_state(bench, toy1):
    run = solo(bench, toy1, 5, snapshots_kept=1)
    before = picture(run.driver)
    path = bench.snapshot_path(5)
    forged = State.from_snapshot(path.read_bytes())
    forged.set("kv/k0", "forged")
    forged.set("counter/c", 1000)
    path.write_bytes(forged.to_snapshot())
    assert State.from_snapshot(path.read_bytes()).root() == forged.root()  # it loads fine
    again = restart(bench, toy1, run, snapshots_kept=1)
    assert again.driver.ignored_snapshots == (5,) and again.driver.restored_from == 0
    assert again.driver.replayed == 5 and picture(again.driver) == before
    assert again.driver.app.state.get("counter/c") == 5


def test_restart_ignores_a_snapshot_filed_under_the_wrong_height(bench, toy1):
    run = solo(bench, toy1, 6)
    before = picture(run.driver)
    directory = bench.root / "node" / "snapshots"
    os.rename(bench.snapshot_path(6), directory / "state-000000000009.snap")  # ahead of the store
    os.rename(bench.snapshot_path(5), directory / "state-000000000003.snap")  # a true state, of another height
    (directory / "state-000000000000.snap").write_bytes(State().to_snapshot())
    (directory / "state-6.snap").write_bytes(b"not a name the driver writes")
    again = restart(bench, toy1, run)
    assert again.driver.ignored_snapshots == (9, 3, 0)
    assert (again.driver.restored_from, again.driver.replayed) == (0, 6)
    assert picture(again.driver) == before


def test_restart_needs_an_application_that_can_execute_the_chain(bench, toy1):
    run = solo(bench, toy1, 3, snapshots=False)
    bench.close(run.driver)
    with pytest.raises(ChainError):
        bench.driver(toy1, snapshots=False, app=ChainApp(toy1.genesis))  # no handlers registered
    bench.stores[-1].close()
    different = toy1.app()
    different.on_end_block(lambda state, ctx: state.set("extra", ctx.height))  # other rules: other state roots
    with pytest.raises(ChainError):
        bench.driver(toy1, snapshots=False, app=different)
    bench.stores[-1].close()
    assert bench.driver(toy1, snapshots=False).height == 3


def test_restart_with_an_application_that_already_holds_a_state(bench, toy1):
    run = solo(bench, toy1, 5)
    before = picture(run.driver)
    blocks = [block for block, _ in run.driver.store.iter_blocks()]
    bench.close(run.driver)

    def app_at(height):
        app = toy1.app()
        for block in blocks[:height]:
            app.apply_block(block)
        return app

    partly = bench.driver(toy1, app=app_at(3))
    assert (partly.restored_from, partly.replayed) == (0, 2)  # snapshots are not consulted
    assert picture(partly) == before
    bench.close(partly)

    # an application that is ahead of the store, or holds another state, is refused
    longer = solo(bench, toy1, 7, name="longer")
    ahead = toy1.app()
    for block, _ in longer.driver.store.iter_blocks():
        ahead.apply_block(block)
    with pytest.raises(ChainError):
        bench.driver(toy1, app=ahead)
    bench.stores[-1].close()
    state = State()
    state.set("kv/k0", "something else")
    block3 = blocks[2]
    wrong = toy1.app(state=state, height=3, last_time_ms=block3.header.time_ms)
    with pytest.raises(ChainError):
        bench.driver(toy1, app=wrong)
    bench.stores[-1].close()
    wrong_time = toy1.app(state=State.from_snapshot(app_at(3).state.to_snapshot()), height=3,
                          last_time_ms=block3.header.time_ms + 1)
    with pytest.raises(ChainError):
        bench.driver(toy1, app=wrong_time)
    bench.stores[-1].close()
    # also at the tip, where no later block would expose the difference
    other = State()
    other.set("kv/k0", "something else")
    wrong_tip = toy1.app(state=other, height=5, last_time_ms=blocks[4].header.time_ms)
    with pytest.raises(ChainError):
        bench.driver(toy1, app=wrong_tip)
    bench.stores[-1].close()
    wrong_hash = toy1.app(state=State.from_snapshot(app_at(5).state.to_snapshot()), height=5,
                          last_time_ms=blocks[4].header.time_ms, last_block_hash=blocks[3].hash())
    with pytest.raises(ChainError):
        bench.driver(toy1, app=wrong_hash)
    bench.stores[-1].close()
    right = toy1.app(state=State.from_snapshot(app_at(5).state.to_snapshot()), height=5,
                     last_time_ms=blocks[4].header.time_ms)
    assert picture(bench.driver(toy1, app=right)) == before


def test_a_restarted_validator_does_not_sign_twice_for_one_round(bench, toy4):
    # The sign guard alone (use_wal=False).  With the write-ahead log, which is the default, the
    # validator continues in round 0 with the same messages: see test_review_runtime.py.
    me = proposer_key(toy4, 1)
    first = bench.driver(toy4, key=me, use_wal=False)
    sent = broadcasts(first.start())
    assert [slot_of(m)[1:] for m in sent] == [("proposal", 1, 0), (PREVOTE, 1, 0)]
    bench.close(first)

    bench.clock.now += 7  # another time, so another block and another hash
    second = bench.driver(toy4, key=me, use_wal=False)
    sent_again = broadcasts(second.start())
    signed = {}
    for message in sent + sent_again:
        signed.setdefault(slot_of(message), set()).add(content_of(message))
    assert all(len(contents) == 1 for contents in signed.values())
    assert second.core.round == 1 and all(m.round >= 1 for m in sent_again)
    bench.close(second)

    # The guard file is what prevents it: without one the same restart signs a second proposal.
    third = bench.driver(toy4, key=me, guard=False)
    unguarded = broadcasts(third.start())
    for message in unguarded:
        signed.setdefault(slot_of(message), set()).add(content_of(message))
    assert len(signed[(me.public_key, "proposal", 1, 0)]) == 2


# ==================================================================================
# several nodes: a deterministic simulation
# ==================================================================================


class KvStream:
    """A client that sends one administrator's ``kv_set`` transactions in nonce order."""

    def __init__(self, toy, signer, count):
        self.toy, self.signer, self.count = toy, signer, count

    def done(self, state):
        return state.get("nonce/" + self.signer.public_key.hex()) or 0

    def make(self, n):
        return self.toy.kv(f"key-{n % 4}", {"n": n, "by": self.signer.public_key.hex()[:8]}, n, signer=self.signer)


class CounterStream:
    """A client that sends the unsigned bumps of one counter in order."""

    def __init__(self, toy, name, count):
        self.toy, self.name, self.count = toy, name, count

    def done(self, state):
        return state.get("counter/" + self.name) or 0

    def make(self, n):
        return self.toy.bump(self.name, n + 1)


class SimNode:
    def __init__(self, index, key, directory):
        self.index, self.key, self.directory = index, key, directory
        self.driver = None
        self.alive = False
        self.epoch = 0  # timers of an earlier life are dropped
        self.skew = 0
        self.seen_height = -1
        self.synced = 0  # blocks taken through on_block
        self.decided = []  # (height, round) of its own core's decisions
        self.boots = []  # (restored_from, replayed, ignored_snapshots) of every start

    @property
    def height(self):
        return self.driver.height


class SimNet:
    """Nodes, a virtual clock and a network that delays, loses and (when told to) cuts.

    Everything random comes from one ``random.Random(seed)`` and events are
    ordered by (time, sequence number), so a run is a function of its seed.
    """

    GOSSIP_MS = 120
    SYNC_BATCH = 4

    def __init__(self, toy, root, *, seed, delay=(1, 40), loss=0.0, observers=0, tx_gossip=True, skews=None,
                 streams=(), driver_class=None, snapshots=True, timeouts=FAST):
        self.toy, self.root = toy, root
        self.rng = random.Random(seed)
        self.delay, self.loss, self.tx_gossip = delay, loss, tx_gossip
        self.snapshots, self.timeouts = snapshots, timeouts
        self.driver_class = driver_class or (lambda node: ChainDriver)
        self.streams = list(streams)
        self.now = START
        self.queue, self.seq = [], 0
        self.cut = set()
        self.triggers = []
        self.signed = {}  # slot -> the distinct things a validator signed for it
        self.chain = {}  # height -> block hash, as first seen on any node
        self.submitted = {}
        self.lost = 0
        self.delivered = 0
        keys = list(toy.keys) + [None] * observers
        self.nodes = [SimNode(i, key, root / f"node{i}") for i, key in enumerate(keys)]
        for node, skew in zip(self.nodes, skews or ()):
            node.skew = skew
        for node in self.nodes:
            self.boot(node)
        self.push(self.GOSSIP_MS, "tick")

    # -- plumbing ------------------------------------------------------------------

    def push(self, delay_ms, kind, *args):
        self.seq += 1
        heapq.heappush(self.queue, (self.now + delay_ms, self.seq, kind, args))

    def boot(self, node):
        store = BlockStore(node.directory / "store", self.toy.genesis)
        node.driver = self.driver_class(node)(
            genesis=self.toy.genesis,
            store=store,
            app=self.toy.app(),
            key=node.key,
            guard_dir=node.directory / "guard",
            clock_ms=lambda: self.now + node.skew,
            timeouts=self.timeouts,
            snapshot_dir=node.directory / "snapshots" if self.snapshots else None,
        )
        node.alive = True
        node.boots.append((node.driver.restored_from, node.driver.replayed, node.driver.ignored_snapshots))
        self.note(node)
        self.apply(node, node.driver.start())

    def crash(self, index):
        node = self.nodes[index]
        node.alive = False
        node.epoch += 1
        node.driver.store.close()

    def restart(self, index):
        self.boot(self.nodes[index])

    def close(self):
        for node in self.nodes:
            if node.driver is not None:
                node.driver.store.close()

    def up(self):
        return [n for n in self.nodes if n.alive and n.index not in self.cut]

    def connected(self, a, b):
        return a.alive and b.alive and a.index not in self.cut and b.index not in self.cut

    def send(self, src, dst, kind, *payload):
        lost = self.rng.random() < self.loss
        delay = self.rng.randint(*self.delay)
        if lost or not self.connected(src, dst):
            self.lost += 1
            return
        self.push(delay, kind, src.index, dst.index, *payload)

    def record(self, node, message):
        assert node.key is not None, "a node without a key signed something"
        signer = message.proposer if isinstance(message, Proposal) else message.validator
        assert signer == node.key.public_key
        self.signed.setdefault(slot_of(message), set()).add(content_of(message))

    def note(self, node):
        """Check every newly committed block of ``node`` against what the other nodes committed."""
        store = node.driver.store
        for height in range(max(node.seen_height, 0) + 1, store.height + 1):
            block_hash = store.get_block(height).hash()
            assert self.chain.setdefault(height, block_hash) == block_hash, f"two blocks at height {height}"
        node.seen_height = max(node.seen_height, store.height)

    def apply(self, node, actions):
        for action in actions:
            if isinstance(action, Broadcast):
                self.record(node, action.message)
                for peer in self.nodes:
                    if peer is not node:
                        self.send(node, peer, "message", action.message)
            elif isinstance(action, ScheduleTimeout):
                self.push(action.delay_ms, "timeout", node.index, node.epoch, action.timeout)
            else:
                assert isinstance(action, Decide)
                node.decided.append((action.decision.height, action.decision.round))
        self.note(node)

    # -- events ----------------------------------------------------------------------

    def _on_message(self, src, dst, message):
        node = self.nodes[dst]
        if self.connected(self.nodes[src], node):
            self.delivered += 1
            self.apply(node, node.driver.on_message(message))

    def _on_timeout(self, index, epoch, timeout):
        node = self.nodes[index]
        if node.alive and node.epoch == epoch:
            self.apply(node, node.driver.on_timeout(timeout))

    def _on_block(self, src, dst, block, commit):
        node = self.nodes[dst]
        if not self.connected(self.nodes[src], node):
            return
        before = node.height
        try:
            actions = node.driver.on_block(block, commit)
        except ChainError:
            return  # out of order (an earlier one was lost): it will be sent again
        node.synced += node.height - before
        self.apply(node, actions)

    def _on_tx(self, src, dst, tx):
        if self.connected(self.nodes[src], self.nodes[dst]):
            self.submit(dst, tx, forward=False)

    def _on_call(self, action):
        action()

    def _on_tick(self):
        for entry in list(self.triggers):
            predicate, action = entry
            if predicate():
                self.triggers.remove(entry)
                action()
        self.clients()
        up = self.up()
        stalled = {}
        for node in up:
            stalled[node.index] = node.height == getattr(node, "tick_height", -1)
            node.tick_height = node.height
        for dst in up:
            ahead = [n for n in up if n.height > dst.height]
            if ahead:  # a lagging node gets the next blocks from one peer that has them
                src = ahead[self.rng.randrange(len(ahead))]
                for height in range(dst.height + 1, min(src.height, dst.height + self.SYNC_BATCH) + 1):
                    store = src.driver.store
                    self.send(src, dst, "block", store.get_block(height), store.get_commit(height))
        for src in up:
            if not stalled[src.index]:
                continue
            for dst in up:  # nothing moved since the last tick: say everything again
                if dst is not src and dst.height == src.height:
                    for message in src.driver.core.messages():
                        self.send(src, dst, "message", message)
            if self.tx_gossip:
                for tx in src.driver.mempool.take(20, 1 << 20):
                    for dst in up:
                        if dst is not src:
                            self.send(src, dst, "tx", tx)
        self.push(self.GOSSIP_MS, "tick")

    # -- transactions ------------------------------------------------------------------

    def submit(self, index, tx, forward=True):
        node = self.nodes[index]
        known = tx.tx_id in node.driver.mempool
        try:
            node.driver.submit_tx(tx)
        except ValidationError:
            return False
        if forward and self.tx_gossip and not known:
            for peer in self.nodes:
                if peer is not node:
                    self.send(node, peer, "tx", tx)
        return True

    def clients(self):
        """Every stream offers its next transaction to one node; which one changes with every transaction."""
        up = self.up()
        if not up:
            return
        best = max(up, key=lambda n: n.height)
        for number, stream in enumerate(self.streams):
            done = stream.done(best.driver.app.state)
            if done < stream.count:
                tx = stream.make(done)
                self.submitted[tx.tx_id] = tx
                self.submit(up[(number + done) % len(up)].index, tx)

    # -- running and checking ------------------------------------------------------------

    def at_height(self, height, nodes=None):
        return lambda: all(n.alive and n.height >= height for n in (nodes or self.nodes))

    def streams_done(self):
        """True once every node has every transaction of every stream in its chain."""
        return all(s.done(n.driver.app.state) == s.count for n in self.nodes if n.alive for s in self.streams)

    def when(self, predicate, action):
        self.triggers.append((predicate, action))

    def run(self, until, limit_ms=120_000):
        deadline = self.now + limit_ms
        while not until():
            assert self.queue, "the simulation ran out of events"
            at, _, kind, args = heapq.heappop(self.queue)
            assert at <= deadline, f"stuck at heights {[n.height for n in self.nodes if n.alive]}"
            self.now = at
            getattr(self, "_on_" + kind)(*args)
        return self

    def heights(self):
        return [n.height for n in self.nodes]

    def blocks(self, index=0):
        return [block for block, _ in self.nodes[index].driver.store.iter_blocks()]

    def check(self):
        """What must hold at any moment of any run."""
        alive = [n for n in self.nodes if n.alive]
        for node in alive:
            driver = node.driver
            assert driver.halted is None
            assert driver.app.height == driver.height
            if driver.height:
                tip = driver.store.get_block(driver.height)
                assert tip.hash() == self.chain[driver.height] == driver.store.tip_hash
                assert driver.app.state_root == tip.header.state_root
                assert driver.app.state.get("meta/blocks") == driver.height
        # nobody signed two different things for one slot, across restarts too
        assert {slot: what for slot, what in self.signed.items() if len(what) > 1} == {}
        # the longest chain, executed again from nothing, gives the same state
        longest = max(alive, key=lambda n: n.height)
        fresh = self.toy.app()
        seen = set()
        previous = GENESIS_TIME
        for block, commit in longest.driver.store.iter_blocks():
            fresh.apply_block(block)
            assert fresh.state_root == block.header.state_root
            assert block.header.time_ms > previous
            previous = block.header.time_ms
            for tx in block.txs:
                assert tx.tx_id not in seen, "a transaction is in the chain twice"
                assert tx.tx_id in self.submitted
                seen.add(tx.tx_id)
        assert fresh.state_root == longest.driver.app.state_root
        for stream in self.streams:
            assert stream.done(fresh.state) <= stream.count
        return fresh

    def committed_txs(self, index=0):
        return [tx for block in self.blocks(index) for tx in block.txs]


@pytest.fixture
def simnet(tmp_path, toy4):
    made = []

    def make(**kwargs):
        kwargs.setdefault("toy", toy4)
        toy = kwargs.pop("toy")
        net = SimNet(toy, tmp_path / f"net{len(made)}", **kwargs)
        made.append(net)
        return net

    yield make
    for net in made:
        net.close()


def default_streams(toy, count=6):
    return [KvStream(toy, toy.admin, count), CounterStream(toy, "alpha", count), KvStream(toy, toy.admin2, count),
            CounterStream(toy, "beta", count)]


def test_four_validators_build_one_chain(simnet, toy4):
    net = simnet(seed=11, loss=0.05, skews=[0, 35, -20, 80], streams=default_streams(toy4))
    net.run(lambda: min(net.heights()) >= 12 and net.streams_done())
    state = net.check().state
    assert min(net.heights()) >= 12
    # identical blocks and identical states on every node
    height = min(net.heights())
    assert len({n.driver.store.get_block(height).hash() for n in net.nodes}) == 1
    for h in range(1, height + 1):
        assert len({n.driver.store.get_block(h).header.state_root for n in net.nodes}) == 1
    # every stream got through, in order, whichever node each transaction was given to
    assert state.get("counter/alpha") == 6 and state.get("counter/beta") == 6
    assert state.get("nonce/" + toy4.admin.public_key.hex()) == 6
    assert state.get("nonce/" + toy4.admin2.public_key.hex()) == 6
    assert state.get("kv/key-1") is not None
    assert len(net.committed_txs()) == 24 == len(net.submitted)
    proposers = {block.header.proposer for block in net.blocks()}
    assert len(proposers) >= 3  # blocks came from different validators
    assert net.lost > 0 and net.delivered > 100
    assert all(n.synced + len(n.decided) >= 12 for n in net.nodes)


def test_the_simulation_is_deterministic(simnet, toy4):
    def run(seed):
        net = simnet(seed=seed, loss=0.05, streams=default_streams(toy4, 3))
        net.run(net.at_height(6))
        net.check()
        return [block.hash() for block in net.blocks()[:6]], net.now, net.delivered, net.lost

    first, again, other = run(5), run(5), run(6)
    assert first == again
    assert other != first  # another seed: other delays, another history


def test_transactions_without_gossip_wait_for_their_node_to_propose(simnet, toy4):
    net = simnet(seed=3, tx_gossip=False)
    txs = {index: toy4.bump(f"counter-{index}", 1) for index in range(4)}
    net.when(net.at_height(1), lambda: [net.submit(index, tx) for index, tx in txs.items()])
    net.submitted.update({tx.tx_id: tx for tx in txs.values()})
    net.run(lambda: len(net.committed_txs()) == 4 and min(net.heights()) >= 6)
    net.check()
    for index, tx in txs.items():
        height, _ = net.nodes[0].driver.store.find_tx(tx.tx_id)
        block = net.nodes[0].driver.store.get_block(height)
        assert block.header.proposer == net.nodes[index].key.public_key  # only that node ever had it
    assert all(len(n.driver.mempool) == 0 for n in net.nodes)


def test_a_node_that_was_cut_off_catches_up_with_on_block(simnet, toy4):
    net = simnet(seed=21, loss=0.02, streams=default_streams(toy4, 8))
    lagging = net.nodes[3]
    others = net.nodes[:3]
    marks = {}

    def cut():
        net.cut.add(3)
        marks["cut"] = lagging.height

    def heal():
        net.cut.discard(3)
        marks["heal"] = (lagging.height, max(net.heights()), lagging.synced)

    net.when(net.at_height(3), cut)
    net.when(lambda: "cut" in marks and min(n.height for n in others) >= marks["cut"] + 6, heal)
    net.run(lambda: "heal" in marks and min(net.heights()) >= marks["heal"][1] + 4)
    net.check()
    behind, tip, synced_before = marks["heal"]
    assert behind <= marks["cut"] + 1 and tip >= behind + 5  # it really missed blocks
    assert synced_before == 0
    assert lagging.synced >= tip - behind  # and got them as final blocks, not through consensus
    # afterwards it takes part again: it decides heights itself and its blocks are accepted
    assert [h for h, _ in lagging.decided if h > tip]
    assert any(b.header.proposer == lagging.key.public_key and b.header.height > tip for b in net.blocks())
    assert len({n.driver.app.state_root for n in net.nodes if n.height == max(net.heights())}) == 1
    # while it was away, the rounds it should have proposed in timed out and the others moved on
    assert any(commit.round > 0 for _, commit in net.nodes[0].driver.store.iter_blocks())


@pytest.mark.parametrize("snapshot", ["kept", "deleted", "newest damaged", "all damaged"])
def test_a_crashed_node_restarts_from_its_directory(simnet, toy4, snapshot):
    net = simnet(seed=31, loss=0.02, streams=default_streams(toy4, 8))
    victim = net.nodes[1]
    others = [n for n in net.nodes if n is not victim]
    marks = {}

    def crash():
        marks["crash"] = victim.height
        net.crash(1)
        directory = victim.directory / "snapshots"
        names = sorted(os.listdir(directory))
        assert names == [f"state-{h:012d}.snap" for h in (marks["crash"] - 1, marks["crash"])]
        if snapshot == "deleted":
            shutil.rmtree(directory)
        elif snapshot == "newest damaged":
            flip_a_byte(directory / names[-1], position=20)
        elif snapshot == "all damaged":
            for name in names:
                flip_a_byte(directory / name, position=20)

    def restart():
        marks["restart"] = max(n.height for n in others)
        net.restart(1)

    net.when(net.at_height(4), crash)
    net.when(lambda: "crash" in marks and min(n.height for n in others) >= marks["crash"] + 4, restart)
    net.run(lambda: "restart" in marks and min(net.heights()) >= marks["restart"] + 4)
    net.check()

    crashed_at = marks["crash"]
    restored_from, replayed, ignored = victim.boots[1]
    assert victim.boots[0] == (0, 0, ())
    if snapshot == "kept":
        assert (restored_from, replayed, ignored) == (crashed_at, 0, ())
    elif snapshot == "deleted":
        assert (restored_from, replayed, ignored) == (0, crashed_at, ())
    elif snapshot == "newest damaged":
        assert (restored_from, replayed, ignored) == (crashed_at - 1, 1, (crashed_at,))
    else:
        assert (restored_from, replayed, ignored) == (0, crashed_at, (crashed_at, crashed_at - 1))
    # it came back where it had stopped, caught up, and takes part again without signing anything twice
    assert victim.synced >= marks["restart"] - crashed_at - 1
    assert [h for h, _ in victim.decided if h > marks["restart"]]
    assert any(slot[0] == victim.key.public_key and slot[2] > marks["restart"] for slot in net.signed)
    assert len({n.driver.store.get_block(min(net.heights())).hash() for n in net.nodes}) == 1


def test_every_node_can_crash_and_come_back(simnet, toy4):
    net = simnet(seed=41, loss=0.03, streams=default_streams(toy4, 10))
    for index in range(4):
        down_at = 2 + 3 * index
        net.when(net.at_height(down_at), lambda index=index: net.crash(index))
        net.when(
            lambda index=index, down_at=down_at: not net.nodes[index].alive
            and min(n.height for n in net.nodes if n.alive) >= down_at + 1,
            lambda index=index: net.restart(index),
        )
    net.run(lambda: all(len(n.boots) == 2 and n.alive for n in net.nodes) and min(net.heights()) >= 15)
    net.check()
    assert [len(n.boots) for n in net.nodes] == [2, 2, 2, 2]


class LyingProposer(ChainDriver):
    """Proposes a block that breaks the rules, once, at ``lie_height`` round 0."""

    lie_height = 0
    lie = ""
    toy = None
    lied = None

    def make_value(self, height, round_):
        if height != self.lie_height or round_ != 0:
            return super().make_value(height, round_)
        honest = Block.decode(super().make_value(height, round_), max_bytes=1 << 22)
        if self.lie == "invalid transaction":
            block = rebody(honest, [self.toy.kv("stolen", "value", 0, signer=self.toy.stranger)])
        elif self.lie == "wrong state root":
            block = reheader(honest, state_root=bytes(32))
        elif self.lie == "time too far ahead":
            block = reheader(honest, time_ms=honest.header.time_ms + DRIFT + 60_000)
        else:
            assert self.lie == "time not after the previous block"
            block = reheader(honest, time_ms=self.app.last_time_ms)
        type(self).lied = block
        return block.encode()


@pytest.mark.parametrize(
    "lie", ["invalid transaction", "wrong state root", "time too far ahead", "time not after the previous block"]
)
def test_a_proposer_that_breaks_the_rules_gets_no_votes(simnet, toy4, lie):
    height = 3
    liar = toy4.validators.proposer(height, 0)
    lying_class = type("Liar", (LyingProposer,), {"lie_height": height, "lie": lie, "toy": toy4})
    net = simnet(
        seed=51, streams=default_streams(toy4, 4),
        driver_class=lambda node: lying_class if node.key.public_key == liar else ChainDriver,
    )
    net.run(net.at_height(height + 3))
    net.check()
    bad = lying_class.lied
    assert bad is not None and (liar, "proposal", height, 0) in net.signed
    assert net.signed[(liar, "proposal", height, 0)] == {(bad.encode(), -1)}
    # nobody voted for it, the liar's own node included: every vote of that round is for nil
    votes = {slot: what for slot, what in net.signed.items() if slot[1] != "proposal" and slot[2:] == (height, 0)}
    assert len(votes) >= 6 and all(what == {None} for what in votes.values())
    assert all(bad.hash() not in what for slot, what in net.signed.items() if slot[1] != "proposal")
    # the height was completed in a later round, by another proposer, with a valid block
    block = net.nodes[0].driver.store.get_block(height)
    commit = net.nodes[0].driver.store.get_commit(height)
    assert commit.round >= 1 and block.hash() != bad.hash()
    assert block.header.proposer == toy4.validators.proposer(height, commit.round) != liar
    assert all(n.driver.store.find_tx(tx.tx_id) is None for n in net.nodes for tx in bad.txs if tx.signer == toy4.stranger.public_key)
    assert net.nodes[0].driver.app.state.get("kv/stolen") is None


def test_a_validator_whose_clock_runs_far_ahead_gets_no_blocks_in(simnet):
    toy = Toy(params=ChainParams(max_tx_bytes=1024, max_block_bytes=1024 + 65_536, max_txs_per_block=100,
                                 block_interval_ms=100, max_clock_drift_ms=300))
    fast = 2
    net = simnet(toy=toy, seed=61, skews=[0, 120, 5_000, -150], streams=default_streams(toy, 4))
    net.run(net.at_height(10))
    net.check()
    blocks = net.blocks()
    wrong_clock = net.nodes[fast].key.public_key
    assert all(block.header.proposer != wrong_clock for block in blocks)
    assert any(slot == (wrong_clock, "proposal", slot[2], 0) for slot in net.signed)  # it did try
    # the other clocks differ by less than the drift and all their blocks went through
    assert {block.header.proposer for block in blocks} == {n.key.public_key for n in net.nodes if n.index != fast}
    # and no block is further ahead of true time than an honest clock can be
    assert all(block.header.time_ms <= net.now + 300 for block in blocks)


def test_an_observer_follows_the_chain_without_a_key(simnet, toy4):
    net = simnet(seed=71, observers=1, streams=default_streams(toy4, 4))
    observer = net.nodes[4]
    net.run(net.at_height(8))
    net.check()
    assert observer.key is None and observer.height >= 8
    assert observer.driver.app.state_root == net.nodes[0].driver.store.get_block(observer.height).header.state_root
    assert len(observer.decided) + observer.synced >= 8 and observer.decided  # it decides from what it hears
    assert not any(slot[0] is None for slot in net.signed)
    guard = observer.directory / "guard"
    assert not guard.exists() or os.listdir(guard) == []


def test_a_cut_off_majority_makes_no_progress_and_recovers(simnet, toy4):
    net = simnet(seed=81, streams=default_streams(toy4, 6))
    marks = {}

    def split():
        net.cut.update({2, 3})  # two of four: nobody has a quorum
        marks["split"] = (max(net.heights()), net.now)

    def heal():
        marks["heal"] = max(net.heights())
        net.cut.clear()

    net.when(net.at_height(3), split)
    net.when(lambda: "split" in marks and net.now >= marks["split"][1] + 4000, heal)
    net.run(lambda: "heal" in marks and min(net.heights()) >= marks["heal"] + 4)
    net.check()
    assert marks["heal"] <= marks["split"][0] + 1  # at most the height that was already under way
    assert min(net.heights()) >= marks["heal"] + 4


@pytest.mark.slow
@pytest.mark.parametrize("seed", [101, 102, 103])
def test_long_run_with_loss_crashes_and_partitions(simnet, toy4, seed):
    net = simnet(seed=seed, loss=0.12, delay=(1, 90), skews=[0, 60, -45, 110], observers=1,
                 streams=default_streams(toy4, 30))
    rng = random.Random(seed * 7)
    state = {"next": 4, "down": None, "cut": None}

    def chaos():
        top = max(n.height for n in net.nodes if n.alive)
        if state["down"] is not None and top >= state["next"]:
            net.restart(state["down"])
            state["down"] = None
            state["next"] = top + 2
        elif state["cut"] is not None and top >= state["next"]:
            net.cut.clear()
            state["cut"] = None
            state["next"] = top + 2
        elif state["down"] is None and state["cut"] is None and top >= state["next"]:
            victim = rng.randrange(4)
            if rng.random() < 0.5:
                net.crash(victim)
                state["down"] = victim
            else:
                net.cut.add(victim)
                state["cut"] = victim
            state["next"] = top + 3
        net.when(lambda: True, chaos)

    net.when(lambda: True, chaos)
    net.run(
        lambda: all(n.alive for n in net.nodes) and not net.cut and min(net.heights()) >= 40 and net.streams_done(),
        limit_ms=600_000,
    )
    fresh = net.check()
    assert fresh.state.get("counter/alpha") == 30 and fresh.state.get("counter/beta") == 30
    assert sum(len(n.boots) - 1 for n in net.nodes) >= 2


# ==================================================================================
# a sign guard that knows less than the validator signed
# ==================================================================================


def guard_files(root, name="node"):
    directory = root / name / "guard"
    return sorted(p for p in directory.iterdir() if p.name.startswith("signguard-"))


def log_files(root, name="node"):
    directory = root / name / "guard"
    return sorted(p for p in directory.iterdir() if p.name.startswith("wal-"))


def note(signed, messages):
    for message in messages:
        signed.setdefault(slot_of(message), set()).add(content_of(message))
    return signed


def signs_at_height_four(bench, toy4, chain):
    """A validator that followed three blocks and has signed in round 0 of height 4."""
    me = proposer_key(toy4, 4)
    driver = bench.driver(toy4, key=me)
    for block, commit in chain[:3]:
        driver.on_block(block, commit)
    sent = broadcasts(driver.start())
    assert [slot_of(m)[1:] for m in sent] == [("proposal", 4, 0), (PREVOTE, 4, 0)]
    assert driver.signing_blocked is None
    bench.close(driver)
    return me, sent


def test_a_validator_that_lost_its_guard_directory_sits_out_the_height_it_may_have_signed(bench, toy4):
    chain = reference_chain(toy4, 5)
    me, sent = signs_at_height_four(bench, toy4, chain)
    shutil.rmtree(bench.root / "node" / "guard")
    bench.clock.now += 7  # another time: a block built now would be another block

    driver = bench.driver(toy4, key=me)
    assert driver.height == 3 and driver.halted is None
    reason = driver.signing_blocked
    assert reason is not None and "sign guard record" in reason and "height 4" in reason and "height 5" in reason
    assert "\n" not in reason and reason.count(". ") == 0  # one sentence
    after = broadcasts(driver.start())
    assert log_files(bench.root) == []  # no log for a height it does not sign at
    # The other three go on to round 1, whose proposer offers a block of its own.
    others = [k for k in toy4.keys if k is not me]
    other_proposer = key_of(toy4, toy4.validators.proposer(4, 1))
    ref = toy4.app()
    for earlier, _ in chain[:3]:
        ref.apply_block(earlier)
    block = toy4.build(ref, [toy4.bump("c", 4)], prev=chain[2], proposer=other_proposer.public_key)
    actions = []
    for message in (
        [proposal_for(toy4, block, round_=1, key=other_proposer)]
        + votes_for(toy4, PREVOTE, block, others, round_=1)
        + votes_for(toy4, PRECOMMIT, block, others, round_=1)
    ):
        actions += driver.on_message(message)
    after += broadcasts(actions)
    assert after == []  # nothing signed at height 4, whatever arrived
    # ... but it follows: three of four validators finalise the block and it has it
    assert driver.height == 4 and len(decisions(actions)) == 1
    # from the next height on it is a validator again
    assert driver.signing_blocked is None
    timer = new_height_timer(actions)
    bench.clock.now += timer.delay_ms
    started = driver.on_timeout(timer.timeout)
    waiting = [a.timeout for a in started if isinstance(a, ScheduleTimeout)]  # for the proposer of height 5
    later = broadcasts(started) + [m for t in waiting for m in broadcasts(driver.on_timeout(t))]
    assert later and all(m.height == 5 for m in later)
    assert driver.last_signed.height == 5
    signed = note(note({}, sent), later)
    assert all(len(contents) == 1 for contents in signed.values())

    # the same after another restart: the record of height 5 is on disk now
    bench.close(driver)
    again = bench.driver(toy4, key=me)
    assert again.signing_blocked is None and again.last_signed.height == 5


def test_the_lost_guard_rule_holds_without_a_write_ahead_log(bench, toy4):
    chain = reference_chain(toy4, 5)
    me = proposer_key(toy4, 4)
    first = bench.driver(toy4, key=me, use_wal=False)
    for block, commit in chain[:3]:
        first.on_block(block, commit)
    assert broadcasts(first.start())
    bench.close(first)
    shutil.rmtree(bench.root / "node" / "guard")
    second = bench.driver(toy4, key=me, use_wal=False)
    assert second.signing_blocked is not None and broadcasts(second.start()) == []


def test_a_node_without_a_key_or_outside_the_validator_set_is_never_said_to_be_blocked(bench, toy4):
    chain = reference_chain(toy4, 3)
    for name, key in (("observer", None), ("stranger", toy4.stranger)):
        driver = bench.driver(toy4, key=key, name=name)
        for block, commit in chain:
            driver.on_block(block, commit)
        bench.close(driver)
        driver = bench.driver(toy4, key=key, name=name)
        assert driver.height == 3 and driver.signing_blocked is None and driver.last_signed is None
        assert broadcasts(driver.start()) == []


def test_a_guard_file_that_is_lost_is_rebuilt_from_the_log_of_the_height(bench, toy4):
    """The record and the lock file are gone, the write-ahead log is not: the log says exactly
    what was signed, so the validator neither sits the height out nor signs anything else."""
    chain = reference_chain(toy4, 5)
    me, sent = signs_at_height_four(bench, toy4, chain)
    for path in guard_files(bench.root):
        path.unlink()
    bench.clock.now += 7
    driver = bench.driver(toy4, key=me)
    assert driver.signing_blocked is None
    record = driver.last_signed
    assert (record.height, record.round, record.step) == (4, 0, PREVOTE)
    again = broadcasts(driver.start())
    assert [content_of(m) for m in again] == [content_of(m) for m in sent]
    signed = note(note({}, sent), again)
    assert all(len(contents) == 1 for contents in signed.values())


def test_a_guard_and_a_log_that_disagree_stop_the_validator_from_starting(bench, toy4):
    from medivote.chain.consensus import SignGuard

    chain = reference_chain(toy4, 5)
    me, sent = signs_at_height_four(bench, toy4, chain)
    record, lock = guard_files(bench.root)
    record.unlink()
    lock.unlink()
    forged = SignGuard(record)
    assert forged.authorize(4, 0, PREVOTE, bytes(32))  # the slot the log has, another message
    forged.close()
    with pytest.raises(StorageError, match="disagree"):
        bench.driver(toy4, key=me)


def test_a_validator_started_twice_before_it_signs_is_not_taken_for_one_that_lost_its_guard(bench, toy1):
    """Building a driver creates the lock file of the guard and the log of height 1.  Neither
    is a sign that anything was signed: a chain must survive its validators being restarted
    before the first block."""
    first = bench.driver(toy1)
    assert first.last_signed is None and first.signing_blocked is None
    bench.close(first)
    assert len(guard_files(bench.root)) == 1 and len(log_files(bench.root)) == 1  # a lock file, a log
    second = bench.driver(toy1)
    assert second.signing_blocked is None
    run = Solo(second, bench.clock, toy1).grow(2)
    assert run.driver.height == 2


def test_logs_without_their_guard_over_an_empty_store_refuse_to_start(bench, toy1):
    first = bench.driver(toy1)
    bench.close(first)
    first.close()
    (lock,) = guard_files(bench.root)
    lock.unlink()  # the guard's files are gone; the log of height 1 (which shows no signature) is not
    for _ in range(2):  # and trying does not change what the next start finds
        with pytest.raises(StorageError, match="without its sign guard"):
            bench.driver(toy1)
        bench.stores[-1].close()
        assert guard_files(bench.root) == [] and len(log_files(bench.root)) == 1
    for path in log_files(bench.root):  # the operator: this validator has never signed
        path.unlink()
    driver = bench.driver(toy1)
    assert driver.signing_blocked is None and broadcasts(driver.start())


def test_logs_without_their_guard_far_above_the_block_store_refuse_to_start(bench, toy1):
    """The block store was put back to an older state and the guard's files are gone, but its
    logs show that the validator was five heights further: one height of silence is not enough."""
    run = solo(bench, toy1, height=2)
    bench.close(run.driver)
    saved = bench.root / "saved"
    shutil.copytree(bench.root / "node" / "store", saved)
    run = Solo(bench.driver(toy1), bench.clock, toy1).grow(5)
    bench.close(run.driver)
    run.driver.close()
    shutil.rmtree(bench.root / "node" / "store")
    shutil.copytree(saved, bench.root / "node" / "store")
    for path in guard_files(bench.root):
        path.unlink()
    with pytest.raises(StorageError, match="up to height 6 .* ends at height 2"):
        bench.driver(toy1)
    assert guard_files(bench.root) == []


def test_last_signed_is_the_guard_record_and_cannot_be_set(bench, toy4):
    from medivote.chain.consensus import SignGuard, SignRecord

    me = proposer_key(toy4, 1)
    driver = bench.driver(toy4, key=me)
    assert driver.last_signed is None
    sent = broadcasts(driver.start())
    record = driver.last_signed
    assert isinstance(record, SignRecord)
    assert (record.height, record.round, record.step) == (1, 0, PREVOTE) == slot_of(sent[-1])[2:] + (PREVOTE,)
    (path,) = [p for p in guard_files(bench.root) if p.name.endswith(".json")]
    assert SignGuard(path).last == record  # what the node's tests used to read from the file
    with pytest.raises(AttributeError):
        driver.last_signed = None
    with pytest.raises(dataclasses.FrozenInstanceError):
        record.height = 0
    bench.close(driver)
    assert bench.driver(toy4, key=me).last_signed == record  # also after a restart
    assert bench.driver(toy4, key=None, name="observer").last_signed is None
    unguarded = bench.driver(toy4, key=me, guard=False, name="unguarded")
    unguarded.start()
    assert unguarded.last_signed.height == 1  # kept in memory when there is no guard directory


def backup_manager(root):
    from medivote.backup.destinations import LocalDirectoryDestination
    from medivote.backup.manager import BackupManager

    from .test_chain_app import toy_key

    signer = toy_key("backup-signer")
    for name in ("copies-a", "copies-b", "work"):
        (root / name).mkdir()
    return BackupManager(
        destinations=[LocalDirectoryDestination(n, root / f"copies-{n}") for n in ("a", "b")],
        key=bytes(range(32)),
        signer=signer,
        trusted_signers=[signer.public_key],
        work_dir=root / "work",
    )


def test_a_validator_restored_from_a_backup_follows_and_signs_nothing_until_it_is_allowed(bench, toy1):
    from medivote.backup.chain import allow_signing_after_restore, backup_node, restore_node

    # The validator of a one-validator chain is backed up at height 3 and goes on to height 6.
    run = solo(bench, toy1, height=3)
    manager = backup_manager(bench.root)
    backup_node(manager, bench.root / "node", genesis=toy1.genesis, store_dir="store")
    run.grow(6)
    original = run.driver
    signed = {}
    final = {h: (original.store.get_block(h), original.store.get_commit(h)) for h in range(4, 7)}
    for block, commit in final.values():  # what the lost validator signed after the backup
        for sig in commit.signatures:
            signed.setdefault(block.header.height, set()).add(block.hash())
    bench.close(original)
    original.close()

    # The machine is lost and the backup is restored: a chain of three blocks, and a guard as old.
    restore_node(manager, bench.root / "restored", toy1.genesis, store_dir="store")
    bench.clock.now += 7
    driver = bench.driver(toy1, name="restored")
    assert driver.height == 3 and driver.last_signed.height == 3
    reason = driver.signing_blocked
    assert reason is not None and "restored from a backup" in reason and "allow_signing_after_restore" in reason
    assert "\n" not in reason and reason.count(". ") == 0
    sent = broadcasts(driver.start())
    for height in (4, 5):  # it follows the chain ...
        actions = driver.on_block(*final[height])
        assert driver.height == height and driver.signing_blocked is not None
        sent += broadcasts(actions) + broadcasts(driver.on_timeout(new_height_timer(actions).timeout))
    assert sent == []  # ... and signs nothing, at heights it signed at before or at new ones
    assert driver.last_signed.height == 3
    bench.close(driver)
    driver.close()

    # The operator: the network (here the lost validator itself) got to height 6, so 7 may be signed at.
    allow_signing_after_restore(bench.root / "restored", 7)
    driver = bench.driver(toy1, name="restored")
    assert driver.height == 5
    reason = driver.signing_blocked
    assert reason is not None and "through height 7" in reason and "from height 8" in reason
    sent = broadcasts(driver.start())
    actions = driver.on_block(*final[6])
    sent += broadcasts(actions)
    assert driver.core.height == 7 and driver.signing_blocked is not None
    sent += broadcasts(driver.on_timeout(new_height_timer(actions).timeout))
    assert sent == [] and driver.height == 6  # height 7 is still within what it was told
    # (Nobody else can finalise height 7 on a chain of one validator: the next test has four.)


def test_after_the_allowed_height_a_restored_validator_signs_again_and_never_below_it(bench, toy4):
    """Four validators, so that the chain goes on without the restored one."""
    from medivote.backup.chain import backup_node, restore_node

    chain = reference_chain(toy4, 7)
    me, before = signs_at_height_four(bench, toy4, chain)
    manager = backup_manager(bench.root)
    backup_node(manager, bench.root / "node", genesis=toy4.genesis, store_dir="store")
    restore_node(manager, bench.root / "restored", toy4.genesis, store_dir="store", signed_through=6)
    bench.clock.now += 7

    driver = bench.driver(toy4, key=me, name="restored")
    assert driver.height == 3 and "through height 6" in driver.signing_blocked
    sent = broadcasts(driver.start())  # the log of height 4 came back with the backup: not even that is sent again
    for height in (4, 5, 6):
        assert driver.signing_blocked is not None
        actions = driver.on_block(*chain[height - 1])
        sent += broadcasts(actions)
        if height < 6:
            sent += broadcasts(driver.on_timeout(new_height_timer(actions).timeout))
    assert sent == [] and driver.height == 6
    assert driver.signing_blocked is None  # height 7 is above what the operator named
    sent = broadcasts(driver.on_timeout(new_height_timer(actions).timeout))
    block = chain[6][0]
    others = [k for k in toy4.keys if k is not me]
    for message in [proposal_for(toy4, block)] + votes_for(toy4, PREVOTE, block, others):
        sent += broadcasts(driver.on_message(message))
    assert sent and all(m.height == 7 for m in sent)
    assert driver.last_signed.height == 7
    assert log_files(bench.root, "restored") and all("7" in p.name[-8:] or "8" in p.name[-8:] for p in log_files(bench.root, "restored"))


# ==================================================================================
# the work limit of a block
# ==================================================================================


def test_a_proposer_fills_its_block_up_to_the_work_limit_and_validators_refuse_more(bench):
    from .test_chain_app import generous_app, heavy_tx, work_app, work_toy

    toy = work_toy(limit=100)
    me = proposer_key(toy, 1)
    driver = bench.driver(toy, key=me, app=work_app(toy))
    heavy = [heavy_tx(toy, n) for n in range(5)]  # 40 each
    cheap = [toy.bump(counter, 1) for counter in ("c", "d")]
    for tx in heavy + cheap:
        driver.submit_tx(tx)
    with pytest.raises(ValidationError, match="more than a whole block"):
        driver.submit_tx(heavy_tx(toy, 9, cost=101))
    block = Block.decode(driver.make_value(1, 0), max_bytes=toy.genesis.params.max_block_bytes)
    assert list(block.txs) == heavy[:2] + cheap  # 82 of 100: the cheap ones were not kept out
    assert driver.app.block_cost(block.txs) == 82 and len(driver.mempool) == 7
    assert driver.validate_value(1, 0, block.encode())

    # A proposer that packs in more: every other rule is kept, and no validator votes for it.
    greedy = toy.build(generous_app(toy), heavy[:3], time_ms=START, proposer=me.public_key)
    assert len(greedy.txs) == 3 and driver.value_id(greedy.encode()) == greedy.hash()
    assert not driver.validate_value(1, 0, greedy.encode())
    with pytest.raises(ChainError, match="max_block_cost"):
        driver.on_block(greedy, toy.commit_for(greedy))
    assert driver.height == 0 and driver.halted is None


def test_revalidation_after_a_block_is_bounded_by_work_not_only_by_number(bench):
    from .test_chain_app import heavy_tx, work_toy

    toy = work_toy(limit=100)  # so a quarter of a block is 25
    checked = []

    def heavy(state, ctx):
        checked.append(ctx.tx.payload["n"])

    def app():
        made = toy.app()
        made.register("heavy", heavy, signed=False, cost=lambda tx: tx.payload["cost"])
        return made

    driver = bench.driver(toy, key=None, app=app())
    for n, cost in enumerate([40, 40, 10, 10, 10, 1, 1]):
        driver.submit_tx(heavy_tx(toy, n, cost=cost))
    chain = reference_chain(toy, 3)
    for expected, (block, commit) in zip(([0], [1], [2, 3]), chain):
        checked.clear()
        driver.on_block(block, commit)
        assert checked == expected  # one however dear it is, then only what fits into 25
    assert len(driver.mempool) == 7 and driver.stale_dropped == 0
    # sixteen cheap ones are still all looked at (the bound by number)
    cheap = bench.driver(toy, key=None, app=app(), name="cheap")
    for n in range(20):
        cheap.submit_tx(heavy_tx(toy, n, cost=1))
    checked.clear()
    cheap.on_block(*chain[0])
    assert checked == list(range(16))


def test_a_check_budget_bounds_what_submit_tx_validates_between_two_blocks(bench):
    from .test_chain_app import heavy_tx, work_toy

    toy = work_toy(limit=100)
    ran = []

    def heavy(state, ctx):
        ran.append(ctx.tx.payload["n"])
        if ctx.tx.payload["n"] >= 100:
            raise ValidationError("no such ring")

    app = toy.app()
    app.register("heavy", heavy, signed=False, cost=lambda tx: tx.payload["cost"])
    driver = bench.driver(toy, key=None, app=app, check_budget=50)
    driver.submit_tx(heavy_tx(toy, 0, cost=90))  # the first is always looked at
    with pytest.raises(MempoolFull, match="before the next block"):
        driver.submit_tx(heavy_tx(toy, 1, cost=1))
    assert ran == [0] and len(driver.mempool) == 1
    assert driver.mempool.rejected_reason(heavy_tx(toy, 1, cost=1)) is None  # not judged, so not remembered

    chain = reference_chain(toy, 2)
    driver.on_block(*chain[0])  # a block: the budget is new
    ran.clear()
    with pytest.raises(ValidationError, match="no such ring"):
        driver.submit_tx(heavy_tx(toy, 100, cost=30))  # invalid, and it cost its work all the same
    driver.submit_tx(heavy_tx(toy, 2, cost=20))  # 50: exactly the budget
    with pytest.raises(MempoolFull):
        driver.submit_tx(heavy_tx(toy, 3, cost=1))
    driver.submit_tx(heavy_tx(toy, 2, cost=20))  # already queued: no work, no refusal
    with pytest.raises(ValidationError, match="rejected recently"):
        driver.submit_tx(heavy_tx(toy, 100, cost=30))  # known to be bad: no work either
    assert ran == [100, 2]

    bench.clock.now += INTERVAL  # no block, but a block interval has passed
    driver.submit_tx(heavy_tx(toy, 3, cost=1))
    assert ran == [100, 2, 3]


@pytest.mark.parametrize("bad", [0, -1, True, 1.5, "10"])
def test_a_check_budget_is_a_positive_integer_or_none(bench, toy4, bad):
    with pytest.raises(ChainError, match="check_budget"):
        bench.driver(toy4, check_budget=bad)


def test_one_proposer_cannot_make_a_node_forget_how_the_blocks_of_the_others_were_proposed(bench, toy4):
    """``header.proposer`` of a block that is new in round R must be the proposer of round R.
    The driver knows "new" from the proposal, in a bounded memory; a validator that floods it
    with proposals for rounds of its own must not push the others out."""
    flooder = proposer_key(toy4, 1, 0)
    honest = proposer_key(toy4, 1, 1)
    me = next(k for k in toy4.keys if k not in (flooder, honest))
    driver = bench.driver(toy4, key=me)
    driver.start()
    ref = toy4.app()
    n = len(toy4.keys)
    for i in range(driver_module._PROPOSAL_NOTES_KEPT + 8):
        block = toy4.build(ref, [], time_ms=START + i, proposer=flooder.public_key)
        driver.on_message(proposal_for(toy4, block, round_=n * i, key=flooder))  # its own rounds, ever further ahead
    assert len(driver._proposal_rounds) == driver_module._PROPOSAL_NOTES_KEPT // n  # its share, no more

    # Round 1: its proposer offers, as new, a block that names the flooder as its builder.
    wrong = toy4.build(ref, [toy4.bump("c", 1)], time_ms=START, proposer=flooder.public_key)
    right = toy4.build(ref, [toy4.bump("c", 1)], time_ms=START + 1, proposer=honest.public_key)
    driver.on_message(proposal_for(toy4, wrong, round_=1, key=honest))
    assert not driver.validate_value(1, 1, wrong.encode())  # judged by the strict rule: refused
    assert driver.validate_value(1, 1, right.encode())


def test_the_operator_can_let_a_lone_validator_that_lost_its_guard_sign_again(bench, toy1):
    """Nobody else can finalise the height a lone validator sits out.  The way out is the
    operator's word, in a restore marker, that it signed nothing above the height named."""
    from medivote.chain.consensus.signguard import RestoreMarker, write_restore_marker

    run = solo(bench, toy1, height=3)
    bench.close(run.driver)
    run.driver.close()
    shutil.rmtree(bench.root / "node" / "guard")
    stuck = bench.driver(toy1)
    assert "height 4" in stuck.signing_blocked and broadcasts(stuck.start()) == []
    assert stuck.on_timeout(Timeout(4, 0, "propose")) == [] and stuck.height == 3  # and nothing ever will
    bench.close(stuck)
    stuck.close()

    write_restore_marker(bench.root / "node" / "guard", RestoreMarker(restored_height=2, signed_through=3))
    driver = bench.driver(toy1)
    assert driver.signing_blocked is None
    run = Solo(driver, bench.clock, toy1).grow(5)
    assert run.driver.height == 5 and run.driver.last_signed.height == 5


def test_a_guard_file_put_back_from_an_old_copy_is_noticed_by_the_commits_it_signed(bench, toy1):
    """No restore marker and no log that knows better: the guard says height 2, and the block
    store holds blocks 3 to 5 with this validator's signature in their commits."""
    run = solo(bench, toy1, height=2)
    (record,) = [p for p in guard_files(bench.root) if p.name.endswith(".json")]
    old_copy = record.read_bytes()
    run.grow(5)
    assert run.driver.last_signed.height == 5
    bench.close(run.driver)
    run.driver.close()

    fine = bench.driver(toy1)  # the control: with its own record it goes on
    assert fine.signing_blocked is None
    bench.close(fine)
    fine.close()

    record.write_bytes(old_copy)
    driver = bench.driver(toy1)
    assert driver.last_signed.height == 2
    reason = driver.signing_blocked
    assert reason is not None and "old copy" in reason and "block 5" in reason and "height 6" in reason
    assert "\n" not in reason and reason.count(". ") == 0
    assert broadcasts(driver.start()) == []  # it had the key to sign height 6 a second time
