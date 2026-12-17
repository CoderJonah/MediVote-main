"""Independent review of the chain runtime: state, application, mempool and driver.

Part 1 closes five known gaps (durable consensus locks, replay protection by
content id, block checks at proposal validation, misbehaviour evidence that is
kept, a mempool that does not keep stale transactions).  Part 2 attacks the
four modules; what was found is fixed and what held is recorded as a test.
"""
import dataclasses
import json
import os

import pytest

import medivote.chain.consensus.wal as wal_module
import medivote.chain.driver as driver_module
from medivote.chain.app import ChainApp
from medivote.chain.block import Block
from medivote.chain.commit import PRECOMMIT, PREVOTE, SIG_TAG_VOTE
from medivote.chain.consensus import (
    Broadcast,
    Decide,
    DuplicateProposalEvidence,
    Proposal,
    ScheduleTimeout,
    Timeout,
    Vote,
    WriteAheadLog,
    sign_proposal,
    verify_evidence,
)
from medivote.chain.consensus.messages import SIG_TAG_PROPOSAL
from medivote.chain.consensus.signguard import SignGuard
from medivote.chain.driver import ChainDriver
from medivote.chain.genesis import ChainParams
from medivote.chain.mempool import Mempool, MempoolFull
from medivote.chain.state import MAX_SNAPSHOT_BYTES, ReadOnlyState, State, StateProof
from medivote.chain.store import BlockStore
from medivote.chain.tx import SIG_TAG_TX, Tx, signed_tx, unsigned_tx
from medivote.codec import tagged_hash
from medivote.crypto import sigs
from medivote.crypto.sigs import SigningKey
from medivote.errors import ChainError, MediVoteError, StorageError, ValidationError

from .test_chain_app import CHAIN, GENESIS_TIME, SMALL, Toy, rebody, reheader
from .test_chain_driver import (
    DRIFT,
    INTERVAL,
    START,
    Bench,
    Solo,
    broadcasts,
    decide_by_hand,
    decisions,
    fail_the_next_append,
    key_of,
    new_height_timer,
    picture,
    proposal_for,
    proposer_key,
    reference_chain,
    restart,
    slot_of,
    solo,
    votes_for,
)
from .test_review_chain import ed25519_sign_with_nonce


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


def resign(tx, key, nonce=4242):
    """The same content signed again by its signer with another nonce: a second, valid ``tx_id``."""
    message = tagged_hash("medivote/sig/" + SIG_TAG_TX, tx.sign_bytes())
    again = dataclasses.replace(tx, signature=ed25519_sign_with_nonce(key.seed, message, nonce))
    assert again.signature_valid() and again.tx_id != tx.tx_id and again.content_id == tx.content_id
    return again


def forged(tx):
    """A copy of ``tx`` with a signature that does not verify: same content id, another tx id."""
    bad = dataclasses.replace(tx, signature=bytes(64))
    assert not bad.signature_valid() and bad.content_id == tx.content_id and bad.tx_id != tx.tx_id
    return bad


def wal_files(bench, name="node"):
    directory = bench.root / name / "guard"
    return sorted(n for n in os.listdir(directory) if n.startswith("wal-")) if directory.is_dir() else []


# ==================================================================================
# 1. durable locks: the driver runs consensus over a write-ahead log
# ==================================================================================


def test_the_log_lives_in_the_guard_directory_one_file_per_height(bench, toy1):
    run = solo(bench, toy1)
    me = toy1.keys[0].public_key.hex()
    assert wal_files(bench) == [f"wal-{me}-{1:012d}.log"]
    assert run.driver.wal_path == str(bench.root / "node" / "guard" / f"wal-{me}-{1:012d}.log")
    assert run.driver.wal_failed is False and run.driver.wal_error is None
    run.grow(3)
    # the log of the height being decided, and the one before it in case the store lost its end
    assert wal_files(bench) == [f"wal-{me}-{3:012d}.log", f"wal-{me}-{4:012d}.log"]
    assert run.driver.wal_path.endswith(f"wal-{me}-{4:012d}.log")


def test_a_validator_keeps_its_lock_over_a_restart(bench, toy4):
    me = next(k for k in toy4.keys if k.public_key != toy4.validators.proposer(1, 0))
    others = [k for k in toy4.keys if k is not me]
    driver = bench.driver(toy4, key=me)
    driver.start()
    block = toy4.build(toy4.app(), [toy4.bump("c", 1)], time_ms=START)
    sent = broadcasts(driver.on_message(proposal_for(toy4, block)))
    for vote in votes_for(toy4, PREVOTE, block, others):
        sent += broadcasts(driver.on_message(vote))
    mine = [m for m in sent if isinstance(m, Vote)]
    assert [(v.type, v.value_id) for v in mine] == [(PREVOTE, block.hash()), (PRECOMMIT, block.hash())]
    assert driver.core.locked_value == block.encode() and driver.core.locked_round == 0
    bench.close(driver)  # the process dies with a precommit out and nothing in the store

    again = bench.driver(toy4, key=me)
    assert again.core.locked_value == block.encode() and again.core.locked_round == 0
    assert again.core.valid_value == block.encode()
    resent = [m for m in broadcasts(again.start()) if isinstance(m, Vote)]
    assert resent == mine  # the very same signatures, not new ones
    # and the others' precommits finish the height it was locked in
    for vote in votes_for(toy4, PRECOMMIT, block, others[:2]):
        again.on_message(vote)
    assert again.height == 1 and again.store.get_block(1) == block


def test_without_the_log_the_lock_is_forgotten(bench, toy4):
    me = next(k for k in toy4.keys if k.public_key != toy4.validators.proposer(1, 0))
    others = [k for k in toy4.keys if k is not me]
    driver = bench.driver(toy4, key=me, use_wal=False)
    assert driver.wal_path is None and wal_files(bench) == []
    driver.start()
    block = toy4.build(toy4.app(), [toy4.bump("c", 1)], time_ms=START)
    driver.on_message(proposal_for(toy4, block))
    for vote in votes_for(toy4, PREVOTE, block, others):
        driver.on_message(vote)
    assert driver.core.locked_value == block.encode()
    bench.close(driver)
    again = bench.driver(toy4, key=me, use_wal=False)
    again.start()
    assert again.core.locked_value is None and again.core.round == 1  # the sign guard alone


def test_no_guard_directory_or_no_validator_key_means_no_log(bench, toy4):
    unguarded = bench.driver(toy4, name="unguarded", guard=False)
    assert unguarded.wal_path is None and unguarded.wal_failed is False
    observer = bench.driver(toy4, name="observer", key=None)
    assert observer.wal_path is None and wal_files(bench, "observer") == []
    stranger = bench.driver(toy4, name="stranger", key=toy4.stranger)  # a key, but not a validator's
    assert stranger.wal_path is None and wal_files(bench, "stranger") == []


def test_use_wal_must_be_a_bool(bench, toy4):
    with pytest.raises(ChainError):
        bench.driver(toy4, use_wal="yes")


def test_a_log_that_cannot_be_written_silences_the_validator_until_the_next_height(bench, toy4, monkeypatch):
    chain = reference_chain(toy4, 2)
    me = next(k for k in toy4.keys if k.public_key not in (toy4.validators.proposer(1, 0), toy4.validators.proposer(2, 0)))

    def broken(self, *records):
        raise StorageError("no space left on device")

    monkeypatch.setattr(WriteAheadLog, "append", broken)
    driver = bench.driver(toy4, key=me)
    actions = driver.start()
    actions += driver.on_message(proposal_for(toy4, chain[0][0]))
    assert broadcasts(actions) == []  # nothing is signed without the log
    assert driver.core.wal_failed and driver.wal_failed is True
    assert "height 1" in driver.wal_error
    assert driver.halted is None
    # it still follows the chain
    driver.on_block(*chain[0])
    assert driver.height == 1
    monkeypatch.undo()
    # and the next height has a log of its own, so the validator is back
    assert driver.wal_failed is False and driver.wal_error is None
    driver.start()
    sent = broadcasts(driver.on_message(proposal_for(toy4, chain[1][0])))
    assert [(m.type, m.value_id) for m in sent] == [(PREVOTE, chain[1][0].hash())]


def test_a_log_that_cannot_be_opened_for_a_new_height_makes_the_node_follow(bench, toy4, monkeypatch):
    chain = reference_chain(toy4, 3)
    me = next(k for k in toy4.keys if k.public_key not in (toy4.validators.proposer(2, 0), toy4.validators.proposer(3, 0)))
    driver = bench.driver(toy4, key=me)
    name = f"wal-{me.public_key.hex()}-{2:012d}.log"
    (bench.root / "node" / "guard" / name).mkdir()  # something in the way of the next log
    driver.on_block(*chain[0])
    assert driver.halted is None and driver.height == 1  # the block is committed all the same
    assert driver.wal_failed is True and "height 2" in driver.wal_error
    driver.start()
    assert broadcasts(driver.on_message(proposal_for(toy4, chain[1][0]))) == []  # it does not sign at this height
    driver.on_block(*chain[1])
    assert driver.wal_failed is False
    driver.start()
    assert len(broadcasts(driver.on_message(proposal_for(toy4, chain[2][0])))) == 1


def test_a_damaged_log_stops_the_driver_from_starting(bench, toy4):
    me = proposer_key(toy4, 1)
    driver = bench.driver(toy4, key=me)
    assert len(broadcasts(driver.start())) == 2
    path = driver.wal_path
    driver.close()
    bench.close(driver)
    data = bytearray(open(path, "rb").read())
    data[100] ^= 1
    open(path, "wb").write(bytes(data))
    with pytest.raises(StorageError):
        bench.driver(toy4, key=me)
    bench.stores[-1].close()
    # the operator removes the log: the validator starts from its sign guard alone, which is safe
    os.unlink(path)
    again = bench.driver(toy4, key=me)
    again.start()
    assert again.core.round == 1


def test_a_second_driver_over_the_same_guard_directory_retires_the_first(bench, toy4):
    me = proposer_key(toy4, 1)
    first = bench.driver(toy4, key=me)
    first.start()
    bench.close(first)
    second = bench.driver(toy4, key=me)  # no error: the first one's log is released
    assert first.halted is not None and "took over" in first.halted
    with pytest.raises(ChainError):
        first.on_timeout(Timeout(1, 0, "propose"))
    assert second.halted is None and second.start() != []
    # another validator's driver in another directory is left alone
    other = bench.driver(toy4, key=toy4.keys[1] if me is not toy4.keys[1] else toy4.keys[2], name="other")
    assert second.halted is None and other.halted is None


def test_close_releases_the_log_and_stops_the_driver(bench, toy4):
    me = proposer_key(toy4, 1)
    driver = bench.driver(toy4, key=me)
    driver.start()
    path = driver.wal_path
    with pytest.raises(StorageError):
        WriteAheadLog(path)  # held by the driver
    driver.close()
    driver.close()  # twice is harmless
    WriteAheadLog(path).close()
    assert driver.halted is not None
    with pytest.raises(ChainError):
        driver.start()


def test_a_halted_driver_releases_its_log(bench, toy1, monkeypatch):
    run = solo(bench, toy1, 1)
    fail_the_next_append(monkeypatch, run.driver)
    path = run.driver.wal_path
    with pytest.raises(StorageError):
        run.next()
    assert run.driver.halted is not None
    WriteAheadLog(path).close()  # another process could open it now


def test_logs_of_finished_heights_are_removed_at_start(bench, toy1):
    run = solo(bench, toy1, 3)
    me = toy1.keys[0].public_key.hex()
    guard = bench.root / "node" / "guard"
    stale = guard / f"wal-{me}-{1:012d}.log"
    stale.write_bytes(b"left behind by a crash")
    foreign = guard / f"wal-{'ab' * 32}-{1:012d}.log"
    foreign.write_bytes(b"not this validator's")
    again = restart(bench, toy1, run)
    assert not stale.exists() and foreign.exists()
    assert again.driver.height == 3
    again.grow(5)


def test_a_restart_in_the_middle_of_a_round_resumes_it_with_the_same_messages(bench, toy4):
    me = proposer_key(toy4, 1)
    first = bench.driver(toy4, key=me)
    sent = broadcasts(first.start())
    bench.close(first)
    bench.clock.now += 7  # a block built now would be another block
    second = bench.driver(toy4, key=me)
    assert broadcasts(second.start()) == sent and second.core.round == 0


def test_the_log_takes_a_block_of_the_largest_size(bench):
    # The log's record limit follows the chain's block size, not the consensus default of 1 MiB.
    big = ChainParams(max_tx_bytes=1024, max_block_bytes=3 << 20, max_txs_per_block=5000, block_interval_ms=100)
    toy = Toy(n=1, params=big)
    driver = bench.driver(toy)
    for n in range(1300):
        assert driver.mempool.add(toy.kv(f"k{n}", "x" * 650, n))
    driver.start()
    assert driver.height == 1 and not driver.wal_failed
    assert len(driver.store.get_block(1).encode()) > 1 << 20


# ==================================================================================
# 2. replay protection keys on the content id
# ==================================================================================


def test_the_pool_knows_a_transaction_by_its_content(toy4):
    pool = Mempool()
    tx = toy4.kv("a", 1, 0)
    twin = resign(tx, toy4.admin)
    assert pool.add(tx) is True
    assert pool.add(twin) is False and len(pool) == 1  # the same statement, signed again
    assert tx.tx_id in pool and tx.content_id in pool
    assert twin.tx_id not in pool  # those bytes are not in the pool
    assert pool.get(tx.content_id) is tx and pool.get(tx.tx_id) is tx and pool.get(twin.tx_id) is None
    pool.remove([tx.content_id])
    assert len(pool) == 0 and pool.total_bytes == 0 and tx.tx_id not in pool


def test_a_committed_transaction_is_refused_under_any_signature(toy4):
    pool = Mempool()
    tx = toy4.kv("a", 1, 0)
    twin = resign(tx, toy4.admin)
    pool.add(tx)
    pool.mark_committed([tx])
    assert pool.was_committed(tx.tx_id) and pool.was_committed(tx.content_id) and pool.was_committed(tx)
    assert pool.was_committed(twin) and not pool.was_committed(twin.tx_id)
    assert pool.add(twin) is False and pool.add(tx) is False and len(pool) == 0


def test_marking_by_id_still_works_and_learns_the_content_of_what_was_pending(toy4):
    pool = Mempool()
    tx, other = toy4.kv("a", 1, 0), toy4.kv("b", 2, 1)
    pool.add(tx)
    pool.mark_committed([tx.tx_id, other.tx_id])  # the old way: ids only
    assert len(pool) == 0
    assert pool.add(resign(tx, toy4.admin)) is False  # it was pending, so its content is known
    assert pool.add(other) is False and pool.was_committed(other.tx_id)
    # all that is known of ``other`` is the id that was given: a re-signed copy cannot be recognised
    assert pool.was_committed(resign(other, toy4.admin)) is False


def test_the_memory_of_committed_transactions_is_bounded_with_both_ids(toy4):
    pool = Mempool(max_remembered=3)
    txs = [toy4.kv("a", n, n) for n in range(5)]
    pool.mark_committed(txs)
    assert [pool.was_committed(t) for t in txs] == [False, False, True, True, True]
    assert [pool.was_committed(t.tx_id) for t in txs] == [False, False, True, True, True]
    assert len(pool._committed) == 3 and len(pool._committed_tx_ids) == 3


def test_submit_tx_refuses_a_committed_transaction_signed_again(bench, toy1):
    run = solo(bench, toy1)
    tx = toy1.kv("a", 1, 0)
    run.driver.submit_tx(tx)
    run.next()
    assert run.driver.height == 1 and run.driver.store.find_tx(tx.tx_id) is not None
    with pytest.raises(ValidationError, match="already in a block"):
        run.driver.submit_tx(resign(tx, toy1.admin))


def test_submit_tx_takes_a_queued_statement_once(bench, toy4):
    driver = bench.driver(toy4)
    tx = toy4.kv("a", 1, 0)
    driver.submit_tx(tx)
    driver.submit_tx(tx)
    driver.submit_tx(resign(tx, toy4.admin))  # nothing to do: the statement is queued
    assert len(driver.mempool) == 1 and driver.mempool.take(10, 1 << 20) == [tx]
    with pytest.raises(ValidationError, match="signature"):
        driver.submit_tx(forged(tx))  # a forgery is told so, queued original or not
    assert driver.mempool.take(10, 1 << 20) == [tx]


def test_a_block_is_built_with_one_transaction_per_content(toy4):
    app = toy4.app()
    tx = toy4.kv("a", 1, 0)
    twin = resign(tx, toy4.admin)
    rejected = []
    block = toy4.build(app, [tx, twin, toy4.kv("b", 2, 1)], rejected=rejected)
    assert [t.tx_id for t in block.txs] == [tx.tx_id, toy4.kv("b", 2, 1).tx_id]
    assert rejected == []  # a duplicate is passed over, not reported as invalid


def unprotected_app(toy, **kwargs):
    """An application whose ``note`` transactions have no replay protection of their own."""
    app = toy.app(**kwargs)

    def note(state, ctx):
        state.set("notes", (state.get("notes") or 0) + 1)

    app.register("note", note, signed=True)
    return app


def test_a_block_with_one_content_twice_is_invalid(toy4):
    # check_block compares tx ids, which lets a statement and its re-signed copy into one block.
    app = unprotected_app(toy4)
    tx = signed_tx(CHAIN, "note", {"n": 1}, toy4.admin)
    twin = resign(tx, toy4.admin)
    honest = toy4.build(app, [tx])
    state = State()  # what executing both would lead to: the block is otherwise in order
    state.set("notes", 2)
    state.set("meta/blocks", 1)
    state.set("meta/last", {"height": 1, "proposer": honest.header.proposer.hex(), "time_ms": honest.header.time_ms})
    doubled = rebody(honest, [tx, twin], state_root=state.root())
    with pytest.raises(ChainError, match="transaction 1 is invalid.*same content"):
        app.validate_block(doubled, prev_hash=toy4.genesis.hash())
    with pytest.raises(ChainError):
        app.apply_block(doubled)
    assert app.height == 0
    app.apply_block(honest)
    assert app.state.get("notes") == 1


# ==================================================================================
# 3. block checks at proposal validation
# ==================================================================================


def test_a_proposal_must_be_the_next_height(toy4):
    app = toy4.app()
    first = toy4.extend(app)
    block = toy4.build(app, prev=first)
    now = block.header.time_ms
    app.validate_proposal(block, prev_hash=first[0].hash(), now_ms=now, round_=0)
    for height in (1, 3, 7):
        other = reheader(block, height=height)
        with pytest.raises(ChainError, match="next block has height 2"):
            app.validate_proposal(other, prev_hash=first[0].hash(), now_ms=now, round_=0)
    with pytest.raises(ChainError):
        app.validate_proposal("block", prev_hash=first[0].hash(), now_ms=now, round_=0)


def test_a_proposal_must_be_later_than_the_previous_block(toy4):
    app = toy4.app()
    first = toy4.extend(app)
    block = toy4.build(app, prev=first)
    for time_ms in (first[0].header.time_ms, first[0].header.time_ms - 1, GENESIS_TIME):
        with pytest.raises(ChainError, match="not after the previous block"):
            app.validate_proposal(
                reheader(block, time_ms=time_ms), prev_hash=first[0].hash(), now_ms=block.header.time_ms, round_=0
            )


def test_a_proposal_is_not_from_further_ahead_than_the_allowed_drift(toy4):
    app = toy4.app()
    block = toy4.build(app, time_ms=START)
    drift = toy4.genesis.params.max_clock_drift_ms
    genesis_hash = toy4.genesis.hash()
    app.validate_proposal(block, prev_hash=genesis_hash, now_ms=START - drift, round_=0)  # exactly at the limit
    app.validate_proposal(block, prev_hash=genesis_hash, now_ms=START + 10**9, round_=0)  # the past is fine
    with pytest.raises(ChainError, match="ahead of this node's clock"):
        app.validate_proposal(block, prev_hash=genesis_hash, now_ms=START - drift - 1, round_=0)
    # also for a block this application has already executed (the remembered result is not a way round)
    app.validate_block(block, prev_hash=genesis_hash)
    with pytest.raises(ChainError, match="ahead of this node's clock"):
        app.validate_proposal(block, prev_hash=genesis_hash, now_ms=START - drift - 1, round_=0)
    for bad in (None, True, -1, 1.5, "now", 2**53):
        with pytest.raises(ChainError, match="now_ms"):
            app.validate_proposal(block, prev_hash=genesis_hash, now_ms=bad, round_=0)
    # a final block is not judged by the clock: validate_block and apply_block take it
    late = toy4.app()
    late.apply_block(block)


def test_a_proposal_names_a_proposer_of_this_height_up_to_its_round(toy4):
    app = toy4.app()
    genesis_hash = toy4.genesis.hash()
    leaders = [toy4.validators.proposer(1, r) for r in range(4)]
    assert len(set(leaders)) == 4
    for built_in, leader in enumerate(leaders):
        block = toy4.build(app, time_ms=START, proposer=leader)
        for round_ in range(6):
            if round_ >= built_in:  # proposed in its own round, or carried into a later one
                app.validate_proposal(block, prev_hash=genesis_hash, now_ms=START, round_=round_)
            else:
                with pytest.raises(ChainError, match="proposer"):
                    app.validate_proposal(block, prev_hash=genesis_hash, now_ms=START, round_=round_)
        app.validate_proposal(block, prev_hash=genesis_hash, now_ms=START)  # no round given: membership only
        app.validate_block(block, prev_hash=genesis_hash)
    outsider = reheader(toy4.build(app, time_ms=START), proposer=toy4.stranger.public_key)
    with pytest.raises(ChainError, match="proposer"):
        app.validate_proposal(outsider, prev_hash=genesis_hash, now_ms=START, round_=10)
    for bad in (True, -1, 1.5, "0"):
        with pytest.raises(ChainError, match="round"):
            app.validate_proposal(toy4.build(app, time_ms=START), prev_hash=genesis_hash, now_ms=START, round_=bad)


def test_the_driver_refuses_a_proposal_that_names_another_validator_as_its_builder(bench, toy4):
    driver = bench.driver(toy4, key=toy4.keys[0])
    leader0, leader1 = toy4.validators.proposer(1, 0), toy4.validators.proposer(1, 1)
    framed = toy4.build(toy4.app(), time_ms=START, proposer=leader1)  # round 0's proposer blames round 1's
    honest = toy4.build(toy4.app(), time_ms=START, proposer=leader0)
    assert driver.validate_value(1, 0, honest.encode()) is True
    assert driver.validate_value(1, 0, framed.encode()) is False
    assert driver.validate_value(1, 1, framed.encode()) is True
    assert driver.validate_value(1, 1, honest.encode()) is True  # round 0's block, proposed again in round 1
    # as a final block from a peer it is taken: the commit says more than the name does
    other = bench.driver(toy4, key=toy4.keys[0], name="other")
    other.on_block(framed, toy4.commit_for(framed))
    assert other.height == 1


def test_the_driver_judges_a_proposal_by_its_own_clock(bench, toy4):
    driver = bench.driver(toy4, key=toy4.keys[0])
    block = toy4.build(toy4.app(), time_ms=START + DRIFT + 1)
    assert driver.validate_value(1, 0, block.encode()) is False
    bench.clock.now += 1
    assert driver.validate_value(1, 0, block.encode()) is True
    # a block that is already final is stored whatever this node's clock says
    bench.clock.now -= 10 * DRIFT
    driver.on_block(block, toy4.commit_for(block))
    assert driver.height == 1


# ==================================================================================
# 4. misbehaviour evidence is kept
# ==================================================================================


def two_proposals(toy, height, round_=0):
    key = proposer_key(toy, height, round_)
    app = toy.app()
    one = toy.build(app, time_ms=START + 5, proposer=key.public_key)
    two = toy.build(app, time_ms=START + 6, proposer=key.public_key)
    return key, [sign_proposal(key, toy.chain_id, height, round_, b.encode(), b.hash()) for b in (one, two)]


def test_evidence_of_double_proposing_is_kept_across_heights(bench, toy4, monkeypatch):
    chain = reference_chain(toy4, 3)
    driver = bench.driver(toy4, key=None)
    driver.start()
    cheat, proposals = two_proposals(toy4, 1)
    for proposal in proposals:
        driver.on_message(proposal)
    [first] = driver.proposal_evidence
    assert isinstance(first, DuplicateProposalEvidence) and first.validator == cheat.public_key
    assert verify_evidence(first, toy4.validators, CHAIN)
    assert driver.evidence == ()  # votes and proposals are reported apart
    driver.on_block(*chain[0])
    driver.on_block(*chain[1])
    assert driver.proposal_evidence == (first,)
    monkeypatch.setattr(driver_module, "MAX_EVIDENCE_KEPT", 1)
    driver.on_block(*chain[2])
    assert driver.proposal_evidence == (first,)
    assert driver.all_evidence == (first,)


def test_evidence_from_a_height_that_was_reached_by_catching_up_is_not_lost(bench, toy4):
    chain = reference_chain(toy4, 2)
    driver = bench.driver(toy4, key=None)
    driver.start()
    cheat = toy4.keys[1]
    # for the height after the current one, before it starts
    for vote in votes_for(toy4, PRECOMMIT, chain[1][0], [cheat]) + votes_for(toy4, PRECOMMIT, None, [cheat], height=2, nil=True):
        driver.on_message(vote)
    assert len(driver.evidence) == 1
    driver.on_block(*chain[0])
    driver.on_block(*chain[1])
    assert [e.validator for e in driver.evidence] == [cheat.public_key]
    assert driver.all_evidence == driver.evidence


def test_the_evidence_kept_from_past_heights_is_bounded(bench, toy4, monkeypatch):
    monkeypatch.setattr(driver_module, "MAX_EVIDENCE_KEPT", 2)
    chain = reference_chain(toy4, 4)
    driver = bench.driver(toy4, key=None)
    cheats = []
    for height in range(1, 5):
        cheat = toy4.keys[height % 4]
        block = chain[height - 1][0]
        for vote in votes_for(toy4, PREVOTE, block, [cheat]) + votes_for(toy4, PREVOTE, None, [cheat], height=height, nil=True):
            driver.on_message(vote)
        _, proposals = two_proposals(toy4, height)
        for proposal in proposals:
            driver.on_message(proposal)
        cheats.append(cheat.public_key)
        driver.on_block(*chain[height - 1])
    assert [e.validator for e in driver.evidence] == cheats[-2:]
    assert len(driver.proposal_evidence) == 2
    assert len(driver.all_evidence) == 4


# ==================================================================================
# 5. the mempool does not keep what has gone stale
# ==================================================================================


def test_a_transaction_that_another_one_made_invalid_is_dropped(bench, toy4):
    # Two different statements with the same nonce: once one is in a block the other can never be.
    app = toy4.app()
    winner, loser = toy4.kv("a", "winner", 0), toy4.kv("a", "loser", 0)
    block, commit = toy4.extend(app, [winner], time_ms=START)
    driver = bench.driver(toy4, key=None)
    driver.submit_tx(loser)
    driver.submit_tx(toy4.bump("c", 1))
    driver.on_block(block, commit)
    assert loser.content_id not in driver.mempool and len(driver.mempool) == 1
    assert driver.stale_dropped == 1


def test_revalidation_is_bounded_per_block_and_goes_round_the_pool(bench, toy4):
    app = toy4.app()
    driver = bench.driver(toy4, key=None, revalidate_per_block=2)
    stale = [toy4.bump(f"c{n}", 1) for n in range(6)]
    for tx in stale:
        driver.submit_tx(tx)
    fresh = toy4.bump("keep", 1)
    driver.submit_tx(fresh)
    chain = toy4.chain(app, [list(stale), [], [], [], []])
    sizes = []
    for block, commit in chain:
        driver.on_block(block, commit)
        sizes.append(len(driver.mempool))
    # block 1 commits all six itself; nothing is left to find but the one that is still good
    assert sizes == [1, 1, 1, 1, 1] and driver.mempool.take(10, 1 << 20) == [fresh]

    # the same without the commit doing the work: invalidated from outside, two checks per block
    other = bench.driver(toy4, key=None, revalidate_per_block=2, name="other")
    doomed = [toy4.kv("x", n, 0, signer=toy4.admin2) for n in range(5)]  # five statements with one nonce
    other.submit_tx(doomed[0])
    for tx in doomed[1:]:
        assert other.mempool.add(tx)  # as if each had been valid when it came
    other.submit_tx(fresh)
    app2 = toy4.app()
    chain2 = toy4.chain(app2, [[toy4.kv("y", 0, 0, signer=toy4.admin2)], [], [], [], []])
    sizes = []
    for block, commit in chain2:
        other.on_block(block, commit)
        sizes.append(len(other.mempool))
    assert sizes == [4, 2, 1, 1, 1]  # two looked at per block, oldest first; the good one stays
    assert other.mempool.take(10, 1 << 20) == [fresh] and other.stale_dropped == 5


def test_revalidation_can_be_switched_off_and_its_argument_is_checked(bench, toy4):
    app = toy4.app()
    block, commit = toy4.extend(app, [toy4.kv("a", "winner", 0)], time_ms=START)
    driver = bench.driver(toy4, key=None, revalidate_per_block=0)
    driver.submit_tx(toy4.kv("a", "loser", 0))
    driver.on_block(block, commit)
    assert len(driver.mempool) == 1 and driver.stale_dropped == 0
    for bad in (-1, True, 1.5, None):
        with pytest.raises(ChainError):
            bench.driver(toy4, name="bad", revalidate_per_block=bad)
        bench.stores[-1].close()


def test_a_failing_recheck_never_stops_a_commit(bench, toy4, monkeypatch):
    app = toy4.app()
    block, commit = toy4.extend(app, [], time_ms=START)
    driver = bench.driver(toy4, key=None)
    driver.submit_tx(toy4.bump("c", 1))

    def broken(tx, *, time_ms=None):
        raise RuntimeError("a bug")

    monkeypatch.setattr(driver.app, "check_tx", broken)
    driver.on_block(block, commit)
    assert driver.height == 1 and driver.halted is None and len(driver.mempool) == 1


def test_transactions_are_evicted_by_age_in_blocks(toy4):
    pool = Mempool(max_age_blocks=3)
    old = toy4.bump("old", 1)
    pool.add(old)
    assert pool.block_committed([]) == [] and pool.block_committed([]) == []
    young = toy4.bump("young", 1)
    pool.add(young)
    assert pool.block_committed([]) == [old]  # three blocks went by without it
    assert len(pool) == 1 and old.tx_id not in pool and pool.total_bytes == len(young.encode())
    assert pool.add(old) is True  # evicted is not refused: it may be valid and come again
    forever = Mempool(max_age_blocks=None)
    forever.add(old)
    for _ in range(50):
        assert forever.block_committed([]) == []
    assert len(forever) == 1
    for bad in (0, -1, True, 1.5):
        with pytest.raises(ValueError):
            Mempool(max_age_blocks=bad)


def test_the_driver_evicts_by_age(bench, toy4):
    app = toy4.app()
    chain = toy4.chain(app, [[], [], []])
    driver = bench.driver(toy4, key=None, mempool=Mempool(max_age_blocks=2), revalidate_per_block=0)
    driver.submit_tx(toy4.bump("c", 1))
    driver.on_block(*chain[0])
    assert len(driver.mempool) == 1
    driver.on_block(*chain[1])
    assert len(driver.mempool) == 0 and driver.stale_dropped == 1


def test_a_rejected_transaction_is_cheap_to_reject_again(bench, toy4, monkeypatch):
    driver = bench.driver(toy4)
    bad = toy4.bump("c", 7)
    with pytest.raises(ValidationError, match="not the next value"):
        driver.submit_tx(bad)
    calls = []
    real = driver.app.check_tx
    monkeypatch.setattr(driver.app, "check_tx", lambda tx, **kw: (calls.append(tx), real(tx, **kw))[1])
    for _ in range(3):
        with pytest.raises(ValidationError, match="rejected recently.*not the next value"):
            driver.submit_tx(bad)
    assert calls == []  # the handler did not run again
    good = toy4.bump("c", 1)
    driver.submit_tx(good)
    assert calls == [good]


def test_a_forgery_cannot_get_the_real_transaction_remembered_as_rejected(bench, toy4):
    driver = bench.driver(toy4)
    tx = toy4.kv("a", 1, 0)
    fake = forged(tx)
    for _ in range(2):
        with pytest.raises(ValidationError, match="signature"):
            driver.submit_tx(fake)
    driver.submit_tx(tx)  # same content id as the forgery, and still welcome
    assert driver.mempool.take(10, 1 << 20) == [tx]
    # a statement the handler refused is remembered under every signature of it
    wrong = toy4.kv("b", 1, 5)
    with pytest.raises(ValidationError, match="wrong nonce"):
        driver.submit_tx(wrong)
    with pytest.raises(ValidationError, match="rejected recently"):
        driver.submit_tx(resign(wrong, toy4.admin))


def test_rejections_are_forgotten_when_the_state_moves_on(bench, toy1):
    run = solo(bench, toy1)
    later = toy1.bump("c", 2)
    with pytest.raises(ValidationError):
        run.driver.submit_tx(later)
    with pytest.raises(ValidationError, match="rejected recently"):
        run.driver.submit_tx(later)
    run.driver.submit_tx(toy1.bump("c", 1))
    run.next()
    run.driver.submit_tx(later)  # valid now: a block later the rejection no longer counts
    assert later.tx_id in run.driver.mempool


def test_the_memory_of_rejections_is_bounded(toy4):
    pool = Mempool(max_rejects=3)
    txs = [toy4.bump("c", n) for n in range(10, 15)]
    for tx in txs:
        pool.remember_reject(tx, "no " * 1000)
    assert [pool.rejected_reason(t) is not None for t in txs] == [False, False, True, True, True]
    assert len(pool.rejected_reason(txs[-1])) <= 200
    pool.forget_rejects()
    assert all(pool.rejected_reason(t) is None for t in txs)
    for bad in (0, -1, True, 1.5, None):
        with pytest.raises(ValueError):
            Mempool(max_rejects=bad)


def test_a_full_pool_is_not_remembered_as_a_rejection(bench, toy4):
    driver = bench.driver(toy4, mempool=Mempool(max_txs=1))
    driver.submit_tx(toy4.bump("c", 1))
    extra = toy4.bump("d", 1)
    for _ in range(2):
        with pytest.raises(MempoolFull):
            driver.submit_tx(extra)
    driver.mempool.clear()
    driver.submit_tx(extra)


def test_rejections_also_expire_with_the_clock(bench, toy4):
    # No block for a while (a stalled chain): what was refused is judged again after a block interval.
    driver = bench.driver(toy4)
    bad = toy4.bump("c", 7)
    with pytest.raises(ValidationError, match="not the next value"):
        driver.submit_tx(bad)
    bench.clock.now += INTERVAL - 1
    with pytest.raises(ValidationError, match="rejected recently"):
        driver.submit_tx(bad)
    bench.clock.now += 1
    with pytest.raises(ValidationError, match="^not the next value"):
        driver.submit_tx(bad)


# ==================================================================================
# Part 2: the state
# ==================================================================================


def slow_root(pairs):
    """The state root computed the obvious way, from the definition in the module docstring."""
    from medivote.codec import canonical_bytes
    from medivote.crypto.merkle import merkle_root

    return merkle_root([canonical_bytes([key, pairs[key]]) for key in sorted(pairs)])


def test_the_root_depends_on_the_pairs_only_whatever_the_history(toy4):
    import random

    rng = random.Random(20261216)
    for trial in range(40):
        model = {}
        state = State()
        layers = [(state, model)]
        for _ in range(rng.randint(1, 40)):
            top, pairs = layers[-1]
            action = rng.random()
            key = f"k/{rng.randint(0, 12)}"
            if action < 0.5:
                value = rng.choice([None, True, 0, -3, "v", [1, {"a": None}], {"b": [2]}, rng.randint(0, 10**6)])
                top.set(key, value)
                pairs[key] = value
            elif action < 0.65:
                top.delete(key)
                pairs.pop(key, None)
            elif action < 0.8 and len(layers) < 4:
                layers.append((top.fork(), dict(pairs)))
            elif action < 0.9 and len(layers) > 1:
                fork, forked = layers.pop()
                fork.commit_into_parent()
                layers[-1] = (layers[-1][0], forked)
            elif len(layers) > 1:
                layers.pop()  # the fork is dropped: nothing of it may remain
            for view, expected in layers[-1:]:
                assert view.root() == slow_root(expected), trial
        while len(layers) > 1:
            fork, forked = layers.pop()
            fork.commit_into_parent()
            layers[-1] = (layers[-1][0], forked)
        final = layers[0][1]
        assert state.root() == slow_root(final) and dict(state.iter_prefix("")) == final
        # a snapshot of it, and a state built in key order from nothing, have the same root
        assert State.from_snapshot(state.to_snapshot()).root() == state.root()
        fresh = State()
        for key in sorted(final, reverse=True):
            fresh.set(key, final[key])
        assert fresh.root() == state.root() and fresh.to_snapshot() == state.to_snapshot()


@pytest.mark.parametrize("size", [1, 2, 3, 4, 5, 8, 9])
def test_a_proof_is_for_one_key_one_value_and_one_root(size):
    from medivote.codec import canonical_bytes

    state = State()
    for n in range(size):
        state.set(f"key/{n:02d}", {"n": n})
    root = state.root()
    proofs = {key: state.proof(key) for key, _ in state.iter_prefix("")}
    other = State()
    other.set("key/00", {"n": 1})
    for key, proof in proofs.items():
        assert proof.verify(root) and proof.decoded_value() == state.get(key)
        assert StateProof.from_obj(proof.to_obj()) == proof
        assert not proof.verify(other.root()) or size == 1 and False
        for wrong_key, wrong in proofs.items():
            if wrong_key == key:
                continue
            # another key, another value, or another place in the tree: never
            assert not dataclasses.replace(proof, key=wrong_key).verify(root)
            assert not dataclasses.replace(proof, value=wrong.value).verify(root)
            assert not dataclasses.replace(proof, index=wrong.index).verify(root)
            assert not dataclasses.replace(proof, path=wrong.path).verify(root) or wrong.path == proof.path
            assert not dataclasses.replace(wrong, key=key, value=proof.value).verify(root)
        for size_lie in (0, size - 1, size + 1, 2 * size):
            assert not dataclasses.replace(proof, size=size_lie).verify(root)
        assert not dataclasses.replace(proof, value=canonical_bytes({"n": 99})).verify(root)
        assert not dataclasses.replace(proof, value=proof.value + b" ").verify(root)  # not canonical
        assert not dataclasses.replace(proof, key=key + "x").verify(root)
        assert not dataclasses.replace(proof, path=proof.path + (bytes(32),)).verify(root)
        if proof.path:
            assert not dataclasses.replace(proof, path=proof.path[:-1]).verify(root)


def test_absence_cannot_be_proven_and_the_api_says_so():
    state = State()
    for n in range(5):
        state.set(f"key/{n}", n)
    root = state.root()
    assert state.proof("key/9") is None and ReadOnlyState(state).proof("nothing") is None
    assert "membership only" in StateProof.__doc__ and "absent" in State.proof.__doc__
    # nobody can make one up from the proofs of the keys that are there
    for key, value in state.iter_prefix(""):
        real = state.proof(key)
        for absent in ("key/9", "key/", "kez/0", key + "0"):
            assert not dataclasses.replace(real, key=absent).verify(root)
    # a deleted key stops being provable under the new root (the old proof is for the old root)
    old = state.proof("key/2")
    state.delete("key/2")
    assert state.proof("key/2") is None and not old.verify(state.root()) and old.verify(root)


@pytest.mark.parametrize("junk", ["0", None, True, -1, 1.5, 2**70, b"x"])
def test_a_proof_with_hostile_fields_is_false_not_an_exception(junk):
    state = State()
    for n in range(6):
        state.set(f"key/{n}", n)
    root = state.root()
    proof = state.proof("key/1")
    assert proof.index == 1
    hostile = [
        dataclasses.replace(proof, index=junk),
        dataclasses.replace(proof, size=junk),
        dataclasses.replace(proof, path=junk),
        dataclasses.replace(proof, path=(junk,) * len(proof.path)),
        dataclasses.replace(proof, path=list(proof.path)),
        dataclasses.replace(proof, value=junk),
        dataclasses.replace(proof, key=junk),
    ]
    for bad in hostile:
        for against in (root, junk, b"", bytes(31)):
            assert bad.verify(against) is False
    assert proof.verify(junk) is False


def test_snapshot_decoding_of_hostile_bytes_is_an_error_or_the_same_bytes():
    import random

    state = State()
    for n in range(12):
        state.set(f"key/{n:02d}", {"n": n, "text": "x" * n})
    good = state.to_snapshot()
    rng = random.Random(7)
    outcomes = {"refused": 0, "same": 0}

    def attempt(data):
        try:
            loaded = State.from_snapshot(data)
        except StorageError:
            outcomes["refused"] += 1
            return
        # whatever is accepted is canonical: one byte string per state
        assert loaded.to_snapshot() == bytes(data)
        outcomes["same"] += 1
        if bytes(data) != good:
            assert loaded.root() != state.root()

    for cut in range(len(good)):
        attempt(good[:cut])
    for _ in range(1500):
        data = bytearray(good)
        for _ in range(rng.randint(1, 3)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        attempt(bytes(data))
    for _ in range(200):
        at = rng.randrange(len(good))
        attempt(good[:at] + bytes(rng.randrange(256) for _ in range(rng.randint(1, 9))) + good[at:])
    attempt(good + b"\x00")
    attempt(good[:8] + (2**64 - 1).to_bytes(8, "big") + good[16:])  # a count no file could hold
    attempt(good[:8] + (10**6).to_bytes(8, "big") + good[16:])
    for junk in (b"", b"MVSTATE1", b"MVSTATE2" + good[8:], bytes(64), None, "text", 5):
        with pytest.raises(StorageError):
            State.from_snapshot(junk)
    assert outcomes["refused"] > 1500 and State.from_snapshot(good).root() == state.root()


def test_fork_misuse_is_refused_or_harmless():
    base = State()
    base.set("a", 1)
    with pytest.raises(ChainError):
        base.commit_into_parent()  # not a fork
    fork = base.fork()
    fork.set("a", 2)
    fork.set("b", 3)
    assert base.get("a") == 1 and "b" not in base
    fork.commit_into_parent()
    fork.commit_into_parent()  # twice: nothing left to commit
    assert (base.get("a"), base.get("b")) == (2, 3) and base.root() == slow_root({"a": 2, "b": 3})
    # a fork of a fork lands in its own parent only
    middle = base.fork()
    inner = middle.fork()
    inner.delete("a")
    inner.commit_into_parent()
    assert base.get("a") == 2 and middle.get("a") is None and middle.root() == slow_root({"b": 3})
    # a dropped fork leaves nothing, and a read-only view has no way to write
    assert base.root() == slow_root({"a": 2, "b": 3})
    view = ReadOnlyState(base)
    for name in ("set", "delete", "fork", "commit_into_parent"):
        assert not hasattr(view, name)


# ==================================================================================
# Part 2: the application
# ==================================================================================


class Unprintable(Exception):
    def __str__(self):
        raise RuntimeError("no text for you")


@pytest.mark.parametrize(
    "error", [ZeroDivisionError("x"), RecursionError("deep"), MemoryError(), StorageError("disk"), KeyError("k"),
              AssertionError("a"), StopIteration(), Unprintable()],
)
def test_whatever_a_handler_raises_the_transaction_is_invalid_and_leaves_no_trace(toy4, error):
    app = toy4.app()

    def explode(state, ctx):
        state.set("kv/half-done", 1)
        raise error

    app.register("explode", explode, signed=False)
    bomb = unsigned_tx(CHAIN, "explode", {})
    before = app.state_root
    with pytest.raises(ValidationError):
        app.check_tx(bomb)
    rejected = []
    block = toy4.build(app, [toy4.bump("c", 1), bomb, toy4.bump("c", 2)], rejected=rejected)
    assert rejected == [bomb] and len(block.txs) == 2
    with pytest.raises(ChainError):
        app.validate_block(rebody(block, [toy4.bump("c", 1), bomb]), prev_hash=toy4.genesis.hash())
    assert app.state_root == before
    app.apply_block(block)
    assert app.state.get("kv/half-done") is None and app.state.get("counter/c") == 2


def test_transactions_that_are_each_valid_but_conflict_make_an_invalid_block(toy4):
    app = toy4.app()
    one, two = toy4.kv("a", "one", 0), toy4.kv("a", "two", 0)  # the same nonce: either, never both
    app.check_tx(one)
    app.check_tx(two)
    rejected = []
    built = toy4.build(app, [one, two], rejected=rejected)
    assert built.txs == (one,) and rejected == [two]
    for order in ([one, two], [two, one]):
        with pytest.raises(ChainError, match="transaction 1 is invalid"):
            app.validate_block(rebody(built, order), prev_hash=toy4.genesis.hash())
        with pytest.raises(ChainError):
            app.apply_block(rebody(built, order))
    assert app.height == 0 and app.state.get("kv/a") is None
    app.apply_block(built)
    assert app.state.get("kv/a") == "one"


def test_a_state_handed_out_by_validate_block_cannot_reach_the_committed_state(toy4):
    app = toy4.app()
    block = toy4.build(app, [toy4.bump("c", 1)])
    root = app.state_root
    after = app.validate_block(block, prev_hash=toy4.genesis.hash())
    after.set("kv/injected", 1)
    after.commit_into_parent()  # lands in the remembered result of the block, which is then not used again
    assert app.state_root == root and app.state.get("kv/injected") is None
    app.apply_block(block)
    assert app.state.get("kv/injected") is None and app.state_root == block.header.state_root


# ==================================================================================
# Part 2: the driver
# ==================================================================================


def test_catch_up_refuses_a_block_whose_commit_is_for_another_block(bench, toy4):
    app = toy4.app()
    real = toy4.build(app, [toy4.bump("c", 1)], time_ms=START)
    twin = toy4.build(app, [], time_ms=START)  # another valid block for the same height
    driver = bench.driver(toy4, key=None)
    for wrong in (toy4.commit_for(twin), toy4.commit_for(real, signers=toy4.keys[:2]), None, "commit", real):
        with pytest.raises(ChainError):
            driver.on_block(real, wrong)
        assert driver.height == 0 and driver.halted is None and driver.unstored is None
    # a commit of the right block for another round is as good as any: what counts is the quorum
    driver.on_block(real, toy4.commit_for(real, round_=3))
    assert driver.height == 1 and driver.store.get_block(1) == real


def test_validate_value_takes_only_a_round(bench, toy4):
    driver = bench.driver(toy4, key=toy4.keys[0])
    block = toy4.build(toy4.app(), time_ms=START)
    assert driver.validate_value(1, 0, block.encode()) is True
    for junk in (True, -1, None, "0", 1.5):
        assert driver.validate_value(1, junk, block.encode()) is False


def feed(run):
    """Submit what ``Solo.grow`` would put into the next block."""
    n = run.driver.height
    run.driver.submit_tx(run.toy.kv(f"k{n % 3}", f"value {n}", n))
    run.driver.submit_tx(run.toy.bump("c", n + 1))


def test_restart_between_the_store_and_the_application(bench, toy1, monkeypatch):
    run = solo(bench, toy1, 2)
    feed(run)

    def dies(block):
        raise ChainError("the process died here")

    monkeypatch.setattr(run.driver.app, "apply_block", dies)
    with pytest.raises(ChainError):
        run.next()
    assert run.driver.halted is not None and run.driver.store.height == 3 and run.driver.app.height == 2
    again = restart(bench, toy1, run)
    assert (again.driver.height, again.driver.app.height, again.driver.replayed) == (3, 3, 1)
    me = toy1.keys[0].public_key.hex()
    assert wal_files(bench) == [f"wal-{me}-{4:012d}.log"]  # the log of the finished height is gone
    again.grow(6)


def test_a_failure_after_the_block_is_applied_halts_instead_of_stalling(bench, toy1, monkeypatch):
    run = solo(bench, toy1, 2)
    feed(run)
    real = run.driver._new_core

    def broken(height, **kwargs):
        raise RuntimeError("out of something")

    monkeypatch.setattr(run.driver, "_new_core", broken)
    with pytest.raises(RuntimeError):
        run.next()
    # stored and applied, but no core for height 4: it must say so, not wait for ever
    assert run.driver.store.height == 3 and run.driver.app.height == 3
    assert run.driver.halted is not None and "could not go on" in run.driver.halted
    with pytest.raises(ChainError):
        run.driver.start()
    monkeypatch.setattr(run.driver, "_new_core", real)
    again = restart(bench, toy1, run)
    assert again.driver.height == 3 and again.driver.replayed == 0
    again.grow(5)


def test_a_snapshot_that_fails_in_an_unexpected_way_does_not_stop_the_chain(bench, toy1, monkeypatch):
    run = solo(bench, toy1, 1)

    def too_big(path, data):
        raise MemoryError()

    monkeypatch.setattr(driver_module, "write_file_atomic", too_big)
    run.grow(3)
    assert run.driver.height == 3 and run.driver.halted is None and run.driver.snapshot_error == "MemoryError"
    monkeypatch.undo()
    run.grow(4)
    assert run.driver.snapshot_error is None


def test_restart_at_every_point_of_a_commit_loses_nothing(bench, toy1, monkeypatch):
    # One validator, so nobody else can supply what a crash loses.  Kill the process (an
    # exception nothing catches) at each step of committing block 3 and restart.

    class Killed(BaseException):
        pass

    def kill(*args, **kwargs):
        raise Killed()

    points = {
        "before the store": lambda d: monkeypatch.setattr(d.store, "append", kill),
        "before the application": lambda d: monkeypatch.setattr(d.app, "apply_block", kill),
        "before the mempool": lambda d: monkeypatch.setattr(d.mempool, "block_committed", kill),
        "before the snapshot": lambda d: monkeypatch.setattr(driver_module, "write_file_atomic", kill),
        "before the next height": lambda d: monkeypatch.setattr(d, "_new_core", kill),
    }
    for name, arm in points.items():
        run = solo(bench, toy1, 2, name=name)
        feed(run)
        proposed = []
        make_value = run.driver.make_value
        monkeypatch.setattr(run.driver, "make_value", lambda h, r: (proposed.append(make_value(h, r)), proposed[-1])[1])
        arm(run.driver)
        with pytest.raises(Killed):
            run.next()
        monkeypatch.undo()
        [signed_for] = proposed
        bench.clock.now += 12_345  # a block built after the restart would be another block
        again = restart(bench, toy1, run, name=name)
        if again.driver.height == 2:  # the block had not reached the store: the log has the lock
            again.next()
        else:
            again.timer = ScheduleTimeout(Timeout(4, 0, driver_module.NEW_HEIGHT), 0)
        assert again.driver.height == 3, name
        assert again.driver.store.get_block(3).encode() == signed_for, name  # the very block it signed for
        assert again.driver.app.state_root == again.driver.store.get_block(3).header.state_root, name
        assert again.driver.app.state.get("counter/c") == 3, name
        again.grow(5)
        assert again.driver.halted is None, name


# ==================================================================================
# 7. the process dies at every durable step of a height
# ==================================================================================
#
# The claim under test: a validator that dies anywhere between receiving a proposal and
# having the block in its store comes back, finishes that height, and at no point, before
# or after, signs two different messages for one height, round and step.  The tests kill
# the process at every write that matters (each append to the write-ahead log, also cut
# short in the middle; each sign guard record; the block store; the application; the
# snapshot), build a new driver over what is on disk, and check both halves of the claim
# against every signature the validator's key ever produced, released or not.


class Killed(BaseException):
    """The process is gone.  Not an ``Exception``: nothing in the node may catch it and go on."""


CUTS = {  # how much of one write to the log reaches the disk
    "torn-1": lambda data: 1,
    "torn-half": lambda data: len(data) // 2,
    "torn-newline": lambda data: len(data) - 1,  # everything but the last newline
    "torn-line": lambda data: min(len(data) - 1, data.find(b"\n") + 40),  # of a batch: one line and a bit
}
WAL_MODES = ("before", *CUTS, "after")
OTHER_MODES = ("before", "after")


class Crash:
    """Counts a node's durable steps and kills the process at one of them, in a chosen way.

    ``signed`` collects ``(public key, tag, bytes)`` of every consensus signature made by
    any key while this object exists, whether or not the message was ever released."""

    def __init__(self, monkeypatch):
        self.at = self.mode = self._cut = None
        self.counting = False
        self.steps = []
        self.signed = []
        crash = self

        class TearingOs:
            """``os`` as the log module sees it: one ``write`` can be cut short."""

            def __getattr__(self, name):
                return getattr(os, name)

            def write(self, fd, data):
                cut, crash._cut = crash._cut, None
                if cut is None:
                    return os.write(fd, data)
                os.write(fd, bytes(data)[: cut(bytes(data))])
                raise Killed()

        monkeypatch.setattr(wal_module, "os", TearingOs())
        real_write = WriteAheadLog._write

        def write(log, payloads):
            mode = crash.step("wal")
            if mode == "before":
                raise Killed()
            if mode in CUTS:
                crash._cut = CUTS[mode]
            real_write(log, payloads)
            if mode is not None:
                raise Killed()  # on disk, and nobody was told

        monkeypatch.setattr(WriteAheadLog, "_write", write)
        self._wrap(monkeypatch, SignGuard, "_persist", "guard", static=True)
        self._wrap(monkeypatch, BlockStore, "append", "store")
        self._wrap(monkeypatch, ChainApp, "apply_block", "apply")
        self._wrap(monkeypatch, driver_module, "write_file_atomic", "snapshot", static=None)
        real_sign = SigningKey.sign

        def sign(key, tag, message):
            signature = real_sign(key, tag, message)
            if tag in (SIG_TAG_VOTE, SIG_TAG_PROPOSAL):
                crash.signed.append((key.public_key, tag, bytes(message)))
            return signature

        monkeypatch.setattr(SigningKey, "sign", sign)

    def _wrap(self, monkeypatch, owner, name, label, static=False):
        real = getattr(owner, name)

        def wrapped(*args, **kwargs):
            mode = self.step(label)
            if mode == "before":
                raise Killed()
            out = real(*args, **kwargs)
            if mode is not None:
                raise Killed()
            return out

        monkeypatch.setattr(owner, name, staticmethod(wrapped) if static else wrapped)

    def step(self, label):
        """Called at every durable step: how to die here, or ``None`` to carry on."""
        if not self.counting:
            return None
        index = len(self.steps)
        self.steps.append(label)
        if index != self.at:
            return None
        self.counting = False
        return self.mode

    def arm(self, at=None, mode=None):
        """Count from here; die at step ``at`` in the way ``mode`` says (``None``: only count)."""
        self.at, self.mode, self.steps, self.counting = at, mode, [], True

    def disarm(self):
        self.counting = False
        return self.steps

    @staticmethod
    def plan(steps):
        return [(at, mode) for at, label in enumerate(steps) for mode in (WAL_MODES if label == "wal" else OTHER_MODES)]


@pytest.fixture
def crash(monkeypatch):
    return Crash(monkeypatch)


def signed_slots(crash, public_key):
    """``(height, round, step) -> the different byte strings this key signed there``; never more than one."""
    slots = {}
    for key, tag, message in crash.signed:
        if key == public_key:
            said = json.loads(message)
            step = said["type"] if tag == SIG_TAG_VOTE else "propose"
            slots.setdefault((said["height"], said["round"], step), set()).add(message)
    twice = {slot: sorted(messages) for slot, messages in slots.items() if len(messages) > 1}
    assert not twice, f"two different messages were signed for one slot: {twice}"
    return slots


def blocks_precommitted(slots, height):
    """The block hashes (hex) this key precommitted at ``height``, in any round."""
    found = set()
    for (h, _, step), messages in slots.items():
        if h == height and step == PRECOMMIT:
            found |= {json.loads(message)["block_hash"] for message in messages}
    return found - {None}


def finish(driver, clock, height, limit=300):
    """Start the node and deliver its own timers, in order, until its chain has ``height`` blocks."""
    if driver.height >= height:
        return
    waiting = [a for a in driver.start() if isinstance(a, ScheduleTimeout)]
    for _ in range(limit):
        if driver.height >= height:
            return
        assert waiting, f"the node is at height {driver.height} and waits for nothing"
        timer = waiting.pop(0)
        clock.now += timer.delay_ms
        waiting += [a for a in driver.on_timeout(timer.timeout) if isinstance(a, ScheduleTimeout)]
    raise AssertionError(f"still at height {driver.height} after {limit} timers")


def resubmit(run):
    """What clients do when their transactions vanished with a node's memory: send them again."""
    try:
        feed(run)
    except ValidationError:
        pass  # they are in the block the node was working on


def lone_validator_dies(bench, toy1, crash, name, at=None, mode=None):
    """A one-validator chain at height 1 works on block 2 and dies at step ``at``.  With
    ``at=None`` nothing dies and the steps of an undisturbed height are returned."""
    crash.signed.clear()
    run = solo(bench, toy1, 1, name=name)
    feed(run)
    crash.arm(at, mode)
    if at is None:
        run.next()
        assert run.driver.height == 2
        return crash.disarm()
    with pytest.raises(Killed):
        run.next()
    crash.disarm()
    bench.close(run.driver)
    bench.clock.now += 12_345  # a block built after the restart would be another block
    return run


def revive(bench, toy1, crash, name, at=None, mode=None):
    """A new driver over the directories of ``name`` that finishes block 2 by its own timers.
    Returns it and the durable steps that took; with ``at`` the process dies again there
    and ``None`` is returned."""
    bench.stores[-1].close()
    crash.arm(at, mode)
    try:
        again = Solo(bench.driver(toy1, name=name), bench.clock, toy1)
        assert again.driver.halted is None and not again.driver.wal_failed, name
        if again.driver.height == 1:
            resubmit(again)
        finish(again.driver, bench.clock, 2)
    except Killed:
        crash.disarm()
        bench.clock.now += 1_000
        return None
    assert at is None or crash.counting, f"{name}: the recovery has no step {at}"
    return again, crash.disarm()


def check_recovered(bench, toy1, crash, again, name):
    me = toy1.keys[0].public_key
    assert again.driver.height == 2 and again.driver.halted is None, name  # liveness
    stored = again.driver.store.get_block(2)
    slots = signed_slots(crash, me)  # safety, slot by slot
    # ... and across rounds: alone it is a quorum, so every precommit of its own is a commit
    assert blocks_precommitted(slots, 2) == {stored.hash().hex()}, name
    assert again.driver.app.state_root == stored.header.state_root, name
    feed(again)  # and the chain goes on
    finish(again.driver, bench.clock, 3)
    assert again.driver.app.state.get("counter/c") == 3 and again.driver.halted is None, name
    assert not [n for n in wal_files(bench, name) if int(n[-16:-4]) <= 2], name
    signed_slots(crash, me)


def test_the_durable_steps_of_a_height_are_the_ones_the_crash_tests_cover(bench, toy1, crash):
    steps = lone_validator_dies(bench, toy1, crash, "survey")
    # round, proposal, prevote, lock, precommit; the block; the snapshot; the log of the next height
    assert steps == [
        "wal", "guard", "wal", "guard", "wal", "wal", "guard", "wal", "store", "apply", "snapshot", "wal",
    ]


def test_a_lone_validator_survives_dying_at_every_durable_step(bench, toy1, crash):
    steps = lone_validator_dies(bench, toy1, crash, "survey")
    for at, mode in Crash.plan(steps):
        name = f"lone-{at}-{mode}"
        lone_validator_dies(bench, toy1, crash, name, at, mode)
        again, _ = revive(bench, toy1, crash, name)
        check_recovered(bench, toy1, crash, again, name)


@pytest.mark.slow
def test_a_lone_validator_survives_dying_again_while_it_recovers(bench, toy1, crash):
    steps = lone_validator_dies(bench, toy1, crash, "survey")
    batches = (steps.index("guard") + 1, steps.index("store") - 3)  # the proposal; the lock
    first = [
        (at, mode)
        for at, mode in Crash.plan(steps)
        if mode == "after" or (mode == "torn-line" and at in batches)
    ]
    twice = 0
    for at, mode in first:
        lone_validator_dies(bench, toy1, crash, "probe", at, mode)
        _, recovery = revive(bench, toy1, crash, "probe")
        bench.root.joinpath("probe").rename(bench.root / f"probe-{at}-{mode}")
        for at2, mode2 in Crash.plan(recovery):
            if mode2 in ("torn-1", "torn-newline"):
                continue
            name = f"twice-{at}-{mode}-{at2}-{mode2}"
            lone_validator_dies(bench, toy1, crash, name, at, mode)
            assert revive(bench, toy1, crash, name, at2, mode2) is None, name
            again, _ = revive(bench, toy1, crash, name)
            check_recovered(bench, toy1, crash, again, name)
            twice += 1
    assert twice > 100


def log_of(bench, toy1, name, height=2):
    return bench.root / name / "guard" / f"wal-{toy1.keys[0].public_key.hex()}-{height:012d}.log"


NOT_A_TORN_RECORD = [b"\x01\x02\x03", b"not a log line", b"f" * 64 + b" {}\n", b"\n", b"0" * 64 + b"x", b"\x00\n"]
LIKE_A_TORN_RECORD = [b"0123abcd", bytes(64), b"ab" * 32 + b' {"kind":"vo', b"abc" + bytes(500)]


def test_a_log_whose_tail_is_garbage_stops_the_validator_and_nothing_is_signed(bench, toy1, crash):
    steps = lone_validator_dies(bench, toy1, crash, "survey")
    precommit_logged = steps.index("store") - 1
    for number, garbage in enumerate(NOT_A_TORN_RECORD):
        name = f"garbage-{number}"
        lone_validator_dies(bench, toy1, crash, name, precommit_logged, "after")
        path = log_of(bench, toy1, name)
        good = path.read_bytes()
        path.write_bytes(good + garbage)
        signed = list(crash.signed)
        for _ in range(2):  # and it does not "repair" the log on the way out
            bench.stores[-1].close()
            with pytest.raises(StorageError):
                bench.driver(toy1, name=name)
            assert path.read_bytes() == good + garbage and crash.signed == signed, name
        # the operator looks, and cuts the garbage off: the lock is still there
        path.write_bytes(good)
        again, _ = revive(bench, toy1, crash, name)
        check_recovered(bench, toy1, crash, again, name)


def test_a_log_whose_tail_looks_like_an_unfinished_record_is_cut_and_used(bench, toy1, crash):
    steps = lone_validator_dies(bench, toy1, crash, "survey")
    points = [steps.index("store") - 1, steps.index("store") - 3]  # the precommit is logged; only the lock is
    for number, garbage in enumerate(LIKE_A_TORN_RECORD):
        for at in points:
            name = f"torn-{number}-{at}"
            lone_validator_dies(bench, toy1, crash, name, at, "after")
            path = log_of(bench, toy1, name)
            good = path.read_bytes()
            path.write_bytes(good + garbage)
            again, _ = revive(bench, toy1, crash, name)
            check_recovered(bench, toy1, crash, again, name)


def test_removing_the_log_is_safe_but_a_lone_validator_that_precommitted_then_stalls(bench, toy1, crash):
    # The documented way out of a damaged log.  Safe: the sign guard alone keeps the validator
    # from signing anything that conflicts.  Not live for a validator that is a quorum by
    # itself and had precommitted: only the block it lost can be decided, and it is gone.
    steps = lone_validator_dies(bench, toy1, crash, "survey")
    lone_validator_dies(bench, toy1, crash, "removed", steps.index("store") - 1, "after")
    before = blocks_precommitted(signed_slots(crash, toy1.keys[0].public_key), 2)
    assert len(before) == 1
    log_of(bench, toy1, "removed").unlink()
    bench.stores[-1].close()
    again = Solo(bench.driver(toy1, name="removed"), bench.clock, toy1)
    resubmit(again)
    with pytest.raises(AssertionError, match="still at height 1"):
        finish(again.driver, bench.clock, 2, limit=60)
    assert again.driver.core.round > 3 and again.driver.halted is None
    assert blocks_precommitted(signed_slots(crash, toy1.keys[0].public_key), 2) == before


def test_a_store_that_lost_its_last_block_gets_the_same_block_again(bench, toy1, crash):
    # The log of a height is kept one block longer for exactly this.
    import shutil

    run = solo(bench, toy1, 1, name="lost")
    feed(run)
    crash.signed.clear()
    bench.close(run.driver)
    shutil.copytree(bench.root / "lost" / "store", bench.root / "store-at-1")
    run = restart(bench, toy1, run, name="lost")
    feed(run)
    run.next()
    block = run.driver.store.get_block(2)
    feed(run)
    crash.arm(1, "after")  # dies in height 3, after its proposal was authorized
    with pytest.raises(Killed):
        run.next()
    crash.disarm()
    bench.close(run.driver)
    shutil.rmtree(bench.root / "lost" / "store")
    shutil.copytree(bench.root / "store-at-1", bench.root / "lost" / "store")
    for snapshot in bench.snapshots("lost"):
        os.unlink(bench.root / "lost" / "snapshots" / snapshot)
    bench.clock.now += 12_345
    again, _ = revive(bench, toy1, crash, "lost")
    assert again.driver.store.get_block(2) == block
    check_recovered(bench, toy1, crash, again, "lost")


def follower_dies(bench, toy4, crash, name, at=None, mode=None, then="the same again"):
    """One of four validators takes block 1 from the proposal to the store and dies at step ``at``.
    Its own votes are needed: with two others it is a quorum.  ``then`` is what happens after
    the restart: the peers send the same again; or the propose timer fires first; or two of
    them and the proposer turn out to be liars and show another block for the same round."""
    crash.signed.clear()
    me = next(k for k in toy4.keys if k.public_key != toy4.validators.proposer(1, 0))
    others = [k for k in toy4.keys if k is not me][:2]

    def gossip_for(block):
        return (
            [proposal_for(toy4, block)]
            + votes_for(toy4, PREVOTE, block, others)
            + votes_for(toy4, PRECOMMIT, block, others)
        )

    def play(node, gossip, timer_first=False):
        actions = node.start()
        if timer_first:
            for action in actions:
                if isinstance(action, ScheduleTimeout):
                    node.on_timeout(action.timeout)
        for message in gossip:
            node.on_message(message)

    block = toy4.build(toy4.app(), [toy4.bump("c", 1)], time_ms=START)
    other_block = toy4.build(toy4.app(), [toy4.bump("d", 1)], time_ms=START)
    gossip = gossip_for(block)
    driver = bench.driver(toy4, key=me, name=name)
    crash.arm(at, mode)
    if at is None:
        play(driver, gossip)
        assert driver.height == 1
        return crash.disarm()
    with pytest.raises(Killed):
        play(driver, gossip)
    crash.disarm()
    bench.close(driver)
    bench.clock.now += 12_345
    again = bench.driver(toy4, key=me, name=name)
    assert again.halted is None and not again.wal_failed, name
    if then == "the same again":
        play(again, gossip)
        assert again.height == 1 and again.store.get_block(1) == block, name  # liveness
        assert again.core.height == 2, name
    elif then == "the timer first":
        play(again, gossip, timer_first=True)
    else:
        play(again, gossip_for(other_block))
        play(again, gossip)
    assert again.halted is None, name
    slots = signed_slots(crash, me.public_key)  # safety: one message per slot, whatever came after
    if again.height == 1:
        decided = again.store.get_block(1)
        assert decided in (block, other_block), name
        if then != "another block":
            assert blocks_precommitted(slots, 1) == {block.hash().hex()}, name
    return again


def test_one_of_four_validators_survives_dying_at_every_durable_step(bench, toy4, crash):
    steps = follower_dies(bench, toy4, crash, "survey")
    assert steps == ["wal", "guard", "wal", "wal", "guard", "wal", "store", "apply", "snapshot", "wal"]
    for at, mode in Crash.plan(steps):
        follower_dies(bench, toy4, crash, f"one-of-four-{at}-{mode}", at, mode)


@pytest.mark.parametrize("then", ["the timer first", "another block"])
def test_whatever_follows_a_crash_no_slot_is_signed_twice(bench, toy4, crash, then):
    steps = follower_dies(bench, toy4, crash, "survey")
    stuck = 0
    for at, mode in Crash.plan(steps):
        if mode in ("before", "torn-half", "after"):
            again = follower_dies(bench, toy4, crash, f"then-{at}-{mode}", at, mode, then=then)
            stuck += again.height == 0
    # the cases are real: somewhere the validator had to keep quiet to stay honest
    assert stuck > 0


# ==================================================================================
# 8. replays across blocks, the proposer of a block, late timers, cheap rejections
# ==================================================================================


def note_tx(toy, n):
    return signed_tx(CHAIN, "note", {"n": n}, toy.admin)


def test_a_transaction_of_an_earlier_block_is_refused_everywhere(toy4):
    app = unprotected_app(toy4)
    blind = unprotected_app(toy4, replay_window=0)  # a node without the rule builds what an attacker would
    tx = note_tx(toy4, 1)
    twin = resign(tx, toy4.admin)
    first = toy4.extend(blind, [tx])
    app.apply_block(first[0])
    assert app.committed_height(tx) == app.committed_height(twin.content_id) == 1
    assert blind.committed_height(tx) is None
    for replay in (tx, twin):
        with pytest.raises(ValidationError, match="already in a block"):
            app.check_tx(replay)
        blind.check_tx(replay)  # nothing else stops it: the handler has no protection of its own
        rejected = []
        assert toy4.build(app, [replay], prev=first, rejected=rejected).txs == () and rejected == [replay]
        bad = toy4.build(blind, [replay], prev=first)
        assert bad.txs == (replay,)
        with pytest.raises(ChainError, match="already in block 1"):
            app.validate_proposal(bad, prev_hash=first[0].hash(), now_ms=bad.header.time_ms, round_=0)
        with pytest.raises(ChainError, match="already in block 1"):
            app.validate_block(bad, prev_hash=first[0].hash())
        with pytest.raises(ChainError, match="already in block 1"):
            app.apply_block(bad)
        assert app.height == 1 and app.state.get("notes") == 1
        blind.validate_block(bad, prev_hash=first[0].hash())  # and it was the window that refused it


def test_the_replay_window_is_a_number_of_blocks_and_its_memory_is_pruned_by_it(toy4):
    app = unprotected_app(toy4, replay_window=2)
    assert app.replay_window == 2 and toy4.app().replay_window == 128
    tx = note_tx(toy4, 1)
    prev = toy4.extend(app, [tx])  # block 1
    prev = toy4.extend(app, [note_tx(toy4, 2)], prev)  # block 2
    with pytest.raises(ValidationError, match="block 1"):  # block 3 looks back at blocks 1 and 2
        app.check_tx(tx)
    prev = toy4.extend(app, [], prev)  # block 3: block 4 looks back at 2 and 3
    assert app.committed_height(tx) is None
    app.check_tx(tx)  # from here on only a handler could refuse it
    assert toy4.build(app, [tx], prev).txs == (tx,)
    for n in range(10, 30):
        prev = toy4.extend(app, [note_tx(toy4, n), note_tx(toy4, 100 + n)], prev)
        assert len(app._recent) <= 4 and len(app._recent_blocks) <= 2  # two blocks of two, never more
    off = unprotected_app(toy4, replay_window=0)
    prev = toy4.extend(off, [tx])
    toy4.extend(off, [tx], prev)
    assert off._recent == {} and off.state.get("notes") == 2
    for bad in (-1, True, 1.5, None, "2", 65_537):
        with pytest.raises(ChainError, match="replay_window"):
            toy4.app(replay_window=bad)


def test_an_application_that_is_given_its_state_must_be_told_the_last_blocks(toy4):
    source = unprotected_app(toy4)
    tx1, tx2 = note_tx(toy4, 1), note_tx(toy4, 2)
    b1 = toy4.extend(source, [tx1])
    b2 = toy4.extend(source, [tx2], b1)

    def restored(**kwargs):
        app = unprotected_app(toy4, **kwargs)
        app.restore(
            State.from_snapshot(source.state.to_snapshot()),
            height=2, last_time_ms=b2[0].header.time_ms, last_block_hash=b2[0].hash(),
        )
        return app

    app = restored()
    app.check_tx(tx1)  # it has not been told: it refuses less than the others, never more
    app.note_committed(2, [tx2.content_id])
    app.note_committed(1, (t.content_id for t in [tx1]))
    assert (app.committed_height(tx1), app.committed_height(tx2)) == (1, 2)
    for tx in (tx1, tx2, resign(tx1, toy4.admin)):
        with pytest.raises(ValidationError, match="already in a block"):
            app.check_tx(tx)
    app.note_committed(1, [])  # telling again replaces what was told
    app.check_tx(tx1)
    for height in (0, 3, -1, True, "1", None, 1.0):
        with pytest.raises(ChainError, match="not one the application has reached"):
            app.note_committed(height, [])
    for ids in ([b"short"], [tx1], [None], [tx1.content_id.hex()], [bytes(32)] * (SMALL.max_txs_per_block + 1)):
        with pytest.raises(ChainError):
            app.note_committed(1, ids)
    assert app.committed_height(tx1) is None and app.committed_height("junk") is None
    narrow = restored(replay_window=1)
    narrow.note_committed(1, [tx1.content_id])  # older than its window: ignored
    narrow.note_committed(2, [tx2.content_id])
    assert (narrow.committed_height(tx1), narrow.committed_height(tx2)) == (None, 2)
    narrow.restore(  # another state: its history is not this one's
        State.from_snapshot(source.state.to_snapshot()), height=2, last_time_ms=b2[0].header.time_ms
    )
    assert narrow.committed_height(tx2) is None


def test_the_driver_refuses_a_replay_as_a_proposal_as_a_final_block_and_after_a_restart(bench, toy4):
    tx = note_tx(toy4, 1)
    blind = unprotected_app(toy4, replay_window=0)
    first = toy4.extend(blind, [tx], time_ms=START)
    replay = toy4.build(blind, [resign(tx, toy4.admin)], prev=first, time_ms=START + 1000)
    clean = toy4.build(blind, [note_tx(toy4, 2)], prev=first, time_ms=START + 1000)
    driver = bench.driver(toy4, app=unprotected_app(toy4))
    driver.on_block(*first)
    bench.clock.now = START + 1000
    assert driver.validate_value(2, 0, clean.encode()) is True
    assert driver.validate_value(2, 0, replay.encode()) is False
    with pytest.raises(ChainError, match="already in block 1"):
        driver.on_block(replay, toy4.commit_for(replay))
    assert driver.height == 1 and driver.halted is None
    with pytest.raises(ValidationError, match="already in a block"):
        driver.submit_tx(resign(tx, toy4.admin, nonce=7))
    bench.close(driver)
    # A new process: the state comes from the snapshot, no block is executed, the pool is new.
    again = bench.driver(toy4, app=unprotected_app(toy4))
    assert (again.restored_from, again.replayed) == (1, 0) and again.app.committed_height(tx) == 1
    assert again.validate_value(2, 0, replay.encode()) is False
    assert again.validate_value(2, 0, clean.encode()) is True
    with pytest.raises(ValidationError, match="already in a block"):
        again.submit_tx(resign(tx, toy4.admin, nonce=8))
    assert len(again.mempool) == 0


def test_a_restarted_node_knows_exactly_the_blocks_of_the_window(bench, toy1):
    run = solo(bench, toy1, 5, app=toy1.app(replay_window=2))
    again = restart(bench, toy1, run, app=toy1.app(replay_window=2))
    assert (again.driver.restored_from, again.driver.replayed) == (5, 0)
    known = {h: [again.driver.app.committed_height(tx) for tx in again.driver.store.get_block(h).txs] for h in range(1, 6)}
    assert known == {1: [None, None], 2: [None, None], 3: [None, None], 4: [4, 4], 5: [5, 5]}
    # the same as a node that executed every block itself
    assert again.driver.app._recent == run.driver.app._recent
    again.grow(7)
    assert sorted(set(again.driver.app._recent.values())) == [6, 7]


def test_a_new_block_names_the_proposer_of_its_own_round_and_a_carried_one_an_earlier(toy4):
    app = toy4.app()
    p0, p1, p2 = (toy4.validators.proposer(1, r) for r in range(3))
    by = {p: toy4.build(app, proposer=p, time_ms=START) for p in (p0, p1, p2)}

    def judge(block, **kwargs):
        app.validate_proposal(block, prev_hash=toy4.genesis.hash(), now_ms=START, **kwargs)

    judge(by[p1], round_=1, valid_round=-1)  # new in round 1: the proposer of round 1 and nobody else
    for other in (p0, p2):
        with pytest.raises(ChainError, match="not the proposer of height 1 round 1"):
            judge(by[other], round_=1, valid_round=-1)
    judge(by[p0], round_=0, valid_round=-1)
    with pytest.raises(ChainError, match="not the proposer of height 1 round 0"):
        judge(by[p1], round_=0, valid_round=-1)
    judge(by[p0], round_=2, valid_round=0)  # carried forward from round 0: who was new by then
    for other in (p1, p2):
        with pytest.raises(ChainError, match="up to round 0"):
            judge(by[other], round_=2, valid_round=0)
    judge(by[p1], round_=2, valid_round=1)
    with pytest.raises(ChainError, match="up to round 1"):
        judge(by[p2], round_=2, valid_round=1)
    judge(by[p0], round_=1)  # not known which: either
    judge(by[p1], round_=1)
    with pytest.raises(ChainError, match="up to round 1"):
        judge(by[p2], round_=1)
    wrong = [
        dict(valid_round=-1), dict(round_=1, valid_round=1), dict(round_=1, valid_round=-2),
        dict(round_=1, valid_round=True), dict(round_=0, valid_round=0), dict(round_=1, valid_round="0"),
    ]
    for arguments in wrong:
        with pytest.raises(ChainError, match="valid_round"):
            judge(by[p0], **arguments)


def round_one(bench, toy4, name="node"):
    """A validator that leads neither round 0 nor round 1 of height 1, and the ones that do."""
    p0, p1 = proposer_key(toy4, 1, 0), proposer_key(toy4, 1, 1)
    me = next(k for k in toy4.keys if k not in (p0, p1))
    driver = bench.driver(toy4, key=me, name=name)
    driver.start()
    return driver, p0, p1, [k for k in toy4.keys if k is not me]


def my_votes(actions, round_):
    return [(m.type, m.value_id) for m in broadcasts(actions) if isinstance(m, Vote) and m.round == round_]


def enter_round_one(toy4, driver, others, block):
    """Two validators are seen in round 1, voting nil: the node follows them there."""
    actions = []
    for vote in votes_for(toy4, PREVOTE, block, others[:2], round_=1, nil=True):
        actions += driver.on_message(vote)
    assert driver.core.round == 1
    return actions


def test_the_driver_refuses_a_new_block_that_names_the_proposer_of_another_round(bench, toy4):
    for name, builder_round, verdict in (("stolen", 0, None), ("own", 1, "its hash")):
        driver, p0, p1, others = round_one(bench, toy4, name)
        builder = (p0, p1)[builder_round]
        block = toy4.build(toy4.app(), [toy4.bump("c", 1)], time_ms=START, proposer=builder.public_key)
        enter_round_one(toy4, driver, others, block)
        # the proposer of round 1 offers the block as new (valid_round = -1), under its own signature
        offer = sign_proposal(p1, toy4.chain_id, 1, 1, block.encode(), block.hash())
        expected = block.hash() if verdict else None
        # (with the two nil prevotes that brought it to round 1, its own nil makes a quorum for nil)
        assert my_votes(driver.on_message(offer), 1)[0] == (PREVOTE, expected), name
        assert driver.validate_value(1, 1, block.encode()) is bool(verdict), name
        assert driver._proposal_rounds == {(1, 1, block.hash()): -1}


def test_the_driver_votes_for_a_block_that_is_carried_forward_under_its_first_proposer(bench, toy4):
    # What a rule "the block names the proposer of the round it is voted on in" would break:
    # the validators locked on a block could never vote for it again, and the height would stall.
    driver, p0, p1, others = round_one(bench, toy4)
    block = toy4.build(toy4.app(), [toy4.bump("c", 1)], time_ms=START)
    assert block.header.proposer == p0.public_key
    actions = driver.on_message(proposal_for(toy4, block))
    for vote in votes_for(toy4, PREVOTE, block, others[:2]):
        actions += driver.on_message(vote)
    assert my_votes(actions, 0) == [(PREVOTE, block.hash()), (PRECOMMIT, block.hash())]  # locked in round 0
    as_new = sign_proposal(p1, toy4.chain_id, 1, 1, block.encode(), block.hash())
    forgery = dataclasses.replace(as_new, signature=bytes(64))
    not_its_round = sign_proposal(p0, toy4.chain_id, 1, 1, block.encode(), block.hash())
    for fake in (forgery, not_its_round):  # anybody can send these: they must not make the block look new
        assert driver.on_message(fake) == [] and driver._proposal_rounds == {(1, 0, block.hash()): -1}
    carried = sign_proposal(p1, toy4.chain_id, 1, 1, block.encode(), block.hash(), 0)
    actions = driver.on_message(carried)
    assert driver._proposal_rounds[(1, 1, block.hash())] == 0
    for vote in votes_for(toy4, PREVOTE, block, others[:2], round_=1):
        actions += driver.on_message(vote)
    assert driver.core.round == 1 and (PREVOTE, block.hash()) in my_votes(actions, 1)
    # the notes are for the heights being decided and go with them
    for vote in votes_for(toy4, PRECOMMIT, block, others[:2], round_=1):
        driver.on_message(vote)
    assert driver.height == 1 and driver._proposal_rounds == {}


def test_the_notes_on_proposals_are_bounded(bench, toy4, monkeypatch):
    # Round 4: the bound is now also per proposer (an equal share of the whole for each of the
    # four validators), so the whole is 12 here where it was 3, and one proposer still gets 3.
    monkeypatch.setattr(driver_module, "_PROPOSAL_NOTES_KEPT", 12)
    driver, p0, p1, others = round_one(bench, toy4)
    app = toy4.app()
    for n in range(6):  # an equivocating proposer signs block after block for its round
        block = toy4.build(app, [toy4.bump(f"c{n}", 1)], time_ms=START)
        driver.on_message(proposal_for(toy4, block))
    assert len(driver._proposal_rounds) == 3
    assert driver.proposal_evidence and driver.halted is None
    # and the whole is still a bound, whatever the shares
    monkeypatch.setattr(driver_module, "_PROPOSAL_NOTES_KEPT", 3)
    block = toy4.build(app, [toy4.bump("late", 1)], time_ms=START, proposer=toy4.validators.proposer(1, 1))
    driver.on_message(proposal_for(toy4, block, round_=1))
    assert len(driver._proposal_rounds) == 3


def test_the_timer_of_the_next_height_may_be_fed_back_late_and_nothing_is_lost(bench, toy4):
    (b1, c1), (b2, c2) = reference_chain(toy4, 2)
    me = next(k for k in toy4.keys if k.public_key != toy4.validators.proposer(2, 0))
    others = [k for k in toy4.keys if k is not me]
    driver = bench.driver(toy4, key=me)
    [timer] = driver.on_block(b1, c1)  # a commit hands back the timer of the next height
    assert timer.timeout == Timeout(2, 0, driver_module.NEW_HEIGHT) and 0 <= timer.delay_ms <= INTERVAL
    # The caller is slow.  Meanwhile a transaction and most of height 2 arrive.
    waiting = toy4.bump("zz", 1)
    driver.submit_tx(waiting)
    for message in [proposal_for(toy4, b2)] + votes_for(toy4, PREVOTE, b2, others[:2]):
        assert driver.on_message(message) == []
    assert driver.height == 1 and driver.core.round == -1 and driver.halted is None  # not started
    bench.clock.now += 50 * INTERVAL
    assert driver.on_timeout(Timeout(1, 0, driver_module.NEW_HEIGHT)) == []  # an older one: not this height
    actions = driver.on_timeout(timer.timeout)
    # everything that waited is used: the proposal and the quorum of prevotes
    assert my_votes(actions, 0) == [(PREVOTE, b2.hash()), (PRECOMMIT, b2.hash())]
    assert driver.on_timeout(timer.timeout) == []  # fed back twice
    for vote in votes_for(toy4, PRECOMMIT, b2, others[:2]):
        actions = driver.on_message(vote)
    [decision] = decisions(actions)
    assert isinstance(actions[-2], Decide) and actions[-1] == ScheduleTimeout(Timeout(3, 0, driver_module.NEW_HEIGHT), 0)
    assert decision.value == b2.encode() and driver.height == 2 and driver.store.get_block(2) == b2
    assert driver.mempool.take(10, 1 << 20) == [waiting]  # still queued for a later block
    assert driver.on_timeout(timer.timeout) == [] and driver.height == 2  # and later still: harmless
    # Never fed back at all (the process that held it is gone): ``start`` does the same.
    bench.close(driver)
    again = bench.driver(toy4, key=me)
    assert again.height == 2 and [a.timeout.height for a in again.start() if isinstance(a, ScheduleTimeout)] == [3]


def test_the_very_same_refused_bytes_cost_no_signature_check_and_no_handler(bench, toy4, monkeypatch):
    driver = bench.driver(toy4)
    wrong = toy4.kv("b", 1, 5)
    with pytest.raises(ValidationError, match="wrong nonce"):
        driver.submit_tx(wrong)
    checks, runs = [], []
    real_verify, real_check = sigs.verify, driver.app.check_tx
    monkeypatch.setattr(sigs, "verify", lambda *a, **kw: (checks.append(a), real_verify(*a, **kw))[1])
    monkeypatch.setattr(driver.app, "check_tx", lambda tx, **kw: (runs.append(tx), real_check(tx, **kw))[1])
    for _ in range(5):
        again = Tx.decode(wrong.encode())  # as it comes from the network: nothing is cached in it
        with pytest.raises(ValidationError, match="rejected recently: wrong nonce"):
            driver.submit_tx(again)
    assert checks == [] and runs == []
    assert driver.mempool.rejected_by_id(wrong.tx_id) == "wrong nonce"
    assert driver.mempool.rejected_by_id(wrong.content_id) is None and driver.mempool.rejected_by_id("x") is None
    # another signature of the same statement: one signature check, still no handler
    twin = resign(wrong, toy4.admin).encode()
    del checks[:]
    with pytest.raises(ValidationError, match="rejected recently"):
        driver.submit_tx(Tx.decode(twin))
    assert len(checks) == 1 and runs == []
    # a forgery of a good transaction is remembered by its own bytes only
    good = toy4.kv("a", 1, 0)
    fake = forged(good)
    with pytest.raises(ValidationError, match="signature"):
        driver.submit_tx(fake)
    del checks[:]
    with pytest.raises(ValidationError, match="rejected recently"):
        driver.submit_tx(Tx.decode(fake.encode()))
    assert checks == [] and runs == [fake]
    driver.submit_tx(good)
    assert driver.mempool.take(10, 1 << 20) == [good]


def test_the_memory_of_refused_ids_is_bounded_with_the_rejections(toy4):
    pool = Mempool(max_rejects=3)
    wrong = toy4.kv("b", 1, 5)
    for n in range(6):  # one statement, signed again and again: one entry
        pool.remember_reject(resign(wrong, toy4.admin, nonce=1000 + n), "no")
    assert len(pool._rejects) == 1 and len(pool._rejected_tx_ids) == 1
    for n in range(10, 20):
        pool.remember_reject(toy4.bump("c", n), "no")
        pool.remember_reject(forged(toy4.kv("a", n, 0)), "no")
    assert len(pool._rejects) == 3 and len(pool._rejected_tx_ids) == 3
    pool.forget_rejects()
    assert pool._rejects == {} and pool._rejected_tx_ids == {} and pool.rejected_by_id(wrong.tx_id) is None


# ==================================================================================================
# ROUND 6
# ==================================================================================================
#
# Round 6 review of the node and chain runtime: stopping, floods, slow blocks, real processes.
#
# What is proven here, by the item of the review it belongs to:
#
# * **Stopping.**  Nothing of a node outlives ``stop``: a connection to the HTTP server that begins,
#   or finishes its request, after the stop is not answered (the store behind the handlers is
#   closed by then), and an inbound peer connection in the middle of its handshake is ended at
#   once instead of living on for the handshake time limit.
# * **The sign guard.**  ``ChainDriver.close()`` (and a driver that halts, or that fails while it is
#   built) frees the lock on the guard file at once, also while something still refers to the
#   driver.
# * **One sender and the check budget.**  A remote address gets a share of the work a node spends on
#   validating transactions between two blocks; an honest transaction from another address is
#   accepted while one address floods.
# * **A block that takes long to execute.**  Four nodes, each on a loop of its own: a block whose
#   execution takes longer than the propose, prevote and precommit time-outs together is still
#   committed (in a later round, because the time-outs grow), every node executes every block it
#   sees once, and the chain goes on.
# * **Real processes** (slow): a second ``medivote node run`` on a data directory in use is refused
#   and the first is unharmed; SIGTERM at twenty random moments under load always ends the process
#   with status 0 within a bound, the node always starts again, and no two runs ever signed
#   different messages for one slot.

import asyncio
import concurrent.futures
import dataclasses
import fcntl
import json
import os
import random
import signal
import subprocess
import sys
import threading
import time

import pytest

from medivote.chain.app import ChainApp
from medivote.chain.consensus import SignGuard
from medivote.chain.consensus.wal import signed_slots as wal_signed_slots
from medivote.chain.driver import ChainDriver
from medivote.chain.genesis import Genesis
from medivote.chain.store import BlockStore
from medivote.chain.tx import unsigned_tx
from medivote.errors import StorageError, ValidationError
from medivote.node.config import Limits, NodeConfig, PeerConfig, Timeouts
from medivote.node.layout import open_data_dir
from medivote.node.rpc import DEFAULT_ADDRESS_SHARE, LOCAL_SOURCE, OTHER_SOURCES, RpcServer, source_key
from medivote.node.service import Node

from .test_cli_node import Process, fetch, site, stored, until  # noqa: F401  (``site`` is a fixture)
from .test_node_support import FAST, LOOPBACK, PARAMS, PASSWORD, Chain, Cluster, http, install, now_ms, wait_for

FLOODER = "198.51.100.7"  # addresses from the ranges set aside for documentation: nothing is sent to them
HONEST = "203.0.113.9"


def run_loop(coro):
    return asyncio.run(coro)


def quiet_chain(n=4):
    """A chain whose block interval is ten minutes: nothing a test does falls into a new check window."""
    chain = Chain(n=n)
    params = dataclasses.replace(PARAMS, block_interval_ms=600_000)
    chain.genesis = Genesis(chain.chain_id, now_ms() - 1000, chain.validators, (chain.admin.public_key,), params)
    return chain


# ==================================================================================================
# 1. one sender and the check budget
# ==================================================================================================


def test_the_account_of_a_sender_is_its_address_and_an_ipv6_sender_counts_by_its_64():
    assert source_key("127.0.0.1") == source_key("127.8.9.1") == source_key("::1") == LOCAL_SOURCE
    assert source_key("::ffff:127.0.0.1") == LOCAL_SOURCE  # IPv4 arriving on an IPv6 socket
    assert source_key("192.0.2.1") == "192.0.2.1" != source_key("192.0.2.2")
    assert source_key("::ffff:192.0.2.1") == "192.0.2.1"  # the same sender on a dual-stack socket
    a, b, c = source_key("2001:db8:1:2::5"), source_key("2001:db8:1:2:ffff:ffff:ffff:ffff"), source_key("2001:db8:1:3::5")
    assert a == b == "2001:db8:1:2::/64" and c == "2001:db8:1:3::/64"
    assert source_key("fe80::1%eth0") == source_key("fe80::2%eth1") == "fe80::/64"
    for bad in ("", "localhost", "999.1.1.1", "1.2.3", None, 7, b"127.0.0.1", ("127.0.0.1",), "127.0.0.1 ", "0x7f.1"):
        assert source_key(bad) == OTHER_SOURCES, bad  # nobody is local by a name that is not an address
    assert LOCAL_SOURCE != OTHER_SOURCES and source_key("0.0.0.0") == "0.0.0.0"


class Counter:
    """A driver over the toy chain with a clock of its own, and an ``RpcServer`` that is never started."""

    def __init__(self, tmp_path, *, budget, share=None, costly=0):
        self.chain = quiet_chain()
        genesis = self.chain.genesis
        self.clock = [genesis.genesis_time_ms + 5000]
        self.looked_at = []
        self.store = BlockStore(tmp_path / "blocks", genesis)
        app = ChainApp(genesis)
        install(app)
        if costly:

            def refuse(state, ctx):
                self.looked_at.append(ctx.tx.payload["n"])
                raise ValidationError("no such ring")

            app.register("costly", refuse, signed=False, cost=costly)
        self.driver = ChainDriver(
            genesis=genesis, store=self.store, app=app, key=None, guard_dir=None,
            clock_ms=lambda: self.clock[0], check_budget=budget,
        )  # fmt: skip
        extra = {} if share is None else {"tx_check_address_share": share}
        self.server = RpcServer(driver=self.driver, **extra)
        self.made = 0

    def post(self, source, tx=None):
        """POST a transaction (a new valid one unless given) as ``source``; the status and the error code."""
        if tx is None:
            self.made += 1
            tx = self.chain.bump(f"c{self.made}", 1)
        body = json.dumps({"tx": tx.encode().hex()}).encode()
        account = LOCAL_SOURCE if source == LOCAL_SOURCE else source_key(source)  # as ``_serve`` hands it over
        response = self.server._dispatch("POST", "/v1/txs", body, account)
        answer = json.loads(response.body)
        return response.status, (answer.get("error") or {}).get("code"), response.retry_after

    def costly_tx(self, n):
        return unsigned_tx(self.chain.chain_id, "costly", {"n": n})

    def close(self):
        self.driver.close()
        self.store.close()


def test_one_address_gets_a_share_of_the_check_budget_and_the_others_keep_theirs(tmp_path):
    node = Counter(tmp_path, budget=8, share=4)  # two units for each remote address
    try:
        assert node.driver.check_budget == 8 and node.driver.check_spent == 0
        flood = [node.post(FLOODER) for _ in range(10)]
        assert [status for status, _, _ in flood] == [200, 200] + [503] * 8
        assert flood[2][1:] == ("mempool_full", 600)  # the answer of a node without room: come back after a block
        assert node.driver.check_spent == 2 and len(node.driver.mempool) == 2  # the refused ones cost the node nothing
        assert node.post(HONEST)[0] == 200  # another address is served while the first is over its share
        # an IPv6 sender cannot multiply its share by moving inside its /64
        assert node.post("2001:db8:1:2::5")[0] == 200 and node.post("2001:db8:1:2:ffff::9")[0] == 200
        assert node.post("2001:db8:1:2:aaaa::1")[0] == 503 and node.post("2001:db8:1:3::1")[0] == 200
        assert node.post(FLOODER)[0] == 503
        # this machine has no share: it is stopped by the node's budget only (6 of 8 units are spent)
        assert [node.post(LOCAL_SOURCE)[0] for _ in range(4)] == [200, 200, 503, 503]
        assert node.driver.check_spent == 8
        assert node.post(HONEST)[0] == 503  # now it is the node's budget that is spent, for everybody
    finally:
        node.close()


def test_without_a_share_one_address_spends_the_whole_budget(tmp_path):
    """The same flood against ``tx_check_address_share=1``: this is what the share is for."""
    node = Counter(tmp_path, budget=8, share=1)
    try:
        assert [node.post(FLOODER)[0] for _ in range(10)] == [200] * 8 + [503] * 2
        assert node.post(HONEST)[0] == 503
    finally:
        node.close()


def test_transactions_that_are_refused_count_against_the_share_and_the_rest_is_not_looked_at(tmp_path):
    """An invalid ballot costs its sender nothing and the node its whole check.  Here: 2 units each."""
    node = Counter(tmp_path, budget=16, costly=2)  # the default share: a quarter, four units for an address
    try:
        assert DEFAULT_ADDRESS_SHARE == 4
        answers = [node.post(FLOODER, node.costly_tx(n)) for n in range(8)]
        assert [status for status, _, _ in answers] == [400, 400] + [503] * 6
        assert answers[0][1] == "invalid_tx" and answers[2][1] == "mempool_full"
        assert node.looked_at == [0, 1]  # six of the eight were refused without being looked at
        assert node.driver.check_spent == 4
        assert node.post(HONEST)[0] == 200 and node.post(HONEST, node.costly_tx(100))[0] == 400
        # A sender's first transaction is always looked at, whatever it costs ...
        assert node.post("192.0.2.33", node.costly_tx(200))[0] == 400 and node.looked_at[-1] == 200
        # ... and what is queued already is answered as ever, also for an address over its share.
        queued = node.chain.bump("queued", 1)
        assert node.post(HONEST, queued)[0] == 200
        before = node.driver.check_spent
        assert node.post(FLOODER, queued)[0] == 200 and node.driver.check_spent == before
    finally:
        node.close()


def test_the_accounts_start_again_when_the_driver_starts_its_own_again(tmp_path):
    node = Counter(tmp_path, budget=8, share=4)
    try:
        window = node.driver.check_window()
        assert [node.post(FLOODER)[0] for _ in range(3)] == [200, 200, 503]
        assert node.driver.check_window() == window  # asking changes nothing
        node.clock[0] += 599_000
        assert node.post(FLOODER)[0] == 503  # not yet a block interval of the clock
        node.clock[0] += 2000
        assert node.driver.check_window() != window and node.driver.check_spent == 0
        assert [node.post(FLOODER)[0] for _ in range(3)] == [200, 200, 503]
        # The window can also begin inside the call that submits: what that call cost is then the
        # only thing in the new account.
        node.clock[0] += 601_000
        node.server._spent_window = node.driver._check_epoch  # as if the server had looked a moment ago
        assert [node.post(FLOODER)[0] for _ in range(3)] == [200, 200, 503]
        assert node.server._spent_by == {FLOODER: 2}
    finally:
        node.close()


def test_the_table_of_senders_is_bounded_and_the_rest_share_one_account(tmp_path, monkeypatch):
    from medivote.node import rpc as rpc_module

    monkeypatch.setattr(rpc_module, "MAX_SOURCES", 3)
    node = Counter(tmp_path, budget=1000, share=500)  # two units for an address
    try:
        for last in (1, 2, 3):
            assert node.post(f"192.0.2.{last}")[0] == 200
        assert [node.post(f"192.0.2.{last}")[0] for last in (10, 11, 12)] == [200, 200, 503]  # one account for all three
        assert set(node.server._spent_by) == {"192.0.2.1", "192.0.2.2", "192.0.2.3", OTHER_SOURCES}
        assert node.post("192.0.2.1")[0] == 200  # who has an account keeps it
    finally:
        node.close()


def test_a_server_over_a_driver_without_a_budget_has_no_shares_and_a_bad_share_is_refused(tmp_path):
    node = Counter(tmp_path, budget=None)
    try:
        assert node.driver.check_budget is None
        assert [node.post(FLOODER)[0] for _ in range(20)] == [200] * 20
        for bad in (0, -1, True, 1.5, "4", None):
            with pytest.raises(ValidationError):
                RpcServer(driver=node.driver, tx_check_address_share=bad)
    finally:
        node.close()


def test_the_share_is_a_limit_of_the_configuration_and_an_older_configuration_still_loads(tmp_path):
    assert Limits().tx_check_address_share == 4
    assert NodeConfig().to_obj()["limits"]["tx_check_address_share"] == 4
    assert NodeConfig.decode(b"{}").limits.tx_check_address_share == 4
    old = NodeConfig().to_obj()
    del old["limits"]["tx_check_address_share"]  # written before the key existed
    assert NodeConfig.decode(json.dumps(old).encode()).limits.tx_check_address_share == 4
    for bad in (0, -1, True, 1_000_001, "4"):
        with pytest.raises(ValidationError):
            Limits(tx_check_address_share=bad)
    cluster = Cluster(tmp_path / "data", chain=quiet_chain(), limits=Limits(tx_check_address_share=9))
    cluster.create(0, cluster.chain.keys[0])
    node = Node(cluster.directory(0), password=PASSWORD, install_handlers=install)
    try:
        assert node.rpc._address_share == 9
    finally:
        run_loop(node.stop())


def test_an_honest_transaction_from_another_address_is_accepted_while_one_address_floods(tmp_path, monkeypatch):
    """Through the real HTTP server.  Every connection of a test comes from 127.0.0.1, so the one
    function that reads the address of a connection is told what to say; ``source_key`` and the
    accounts are the real ones."""
    current = [LOCAL_SOURCE]
    monkeypatch.setattr(RpcServer, "_source_of", staticmethod(lambda writer: source_key(current[0])))

    async def scenario():
        chain = quiet_chain()  # one of four validators: no blocks, so one check window for the whole test
        cluster = Cluster(tmp_path / "data", chain=chain, limits=Limits(tx_check_budget=40, tx_check_address_share=4))
        node = await cluster.start(0)
        try:
            port, made = node.rpc_port, 0

            async def post(source, valid):
                nonlocal made
                made += 1
                current[0] = source
                tx = chain.bump(f"e{made}", 1 if valid else 7)  # 7: "not the next value", refused by the handler
                status, _, body = await http(port, "POST", "/v1/txs", {"tx": tx.encode().hex()})
                return status

            flood, honest = [], []
            for burst in range(5):
                flood += [await post(FLOODER, False) for _ in range(40)]
                honest.append(await post(HONEST, True))
            # the flooder had ten units' worth looked at and was turned away 190 times ...
            assert flood[:10] == [400] * 10 and set(flood[10:]) == {503}
            # ... and every honest transaction got in, with most of the node's budget still unspent
            assert honest == [200] * 5 and len(node.driver.mempool) == 5
            assert node.driver.check_spent == 15 and node.failure is None
        finally:
            await cluster.stop_all()

    run_loop(scenario())


# ==================================================================================================
# 2. nothing of a node outlives its stop
# ==================================================================================================


class FakeTransport:
    def __init__(self):
        self.aborted = self.closed = False

    def abort(self):
        self.aborted = True

    def close(self):
        self.closed = True

    def is_closing(self):
        return self.aborted or self.closed

    def set_write_buffer_limits(self, high=None, low=None):
        pass


class FakeWriter:
    def __init__(self):
        self.transport = FakeTransport()
        self.written = []

    def get_extra_info(self, name, default=None):
        return (LOOPBACK, 5) if name == "peername" else default

    def write(self, data):
        self.written.append(data)

    async def drain(self):
        pass

    def can_write_eof(self):
        return False

    def close(self):
        self.transport.close()


def test_a_connection_that_begins_or_ends_its_request_after_the_stop_is_not_answered(tmp_path):
    """``stop`` cancels the connections it knows.  One that was accepted in the same turn of the loop
    has not begun and is not among them; it would go on to read a request and run a handler over
    a store that is closed."""
    request = b"GET /v1/count HTTP/1.1\r\nHost: localhost\r\n\r\n"

    async def scenario():
        cluster = Cluster(tmp_path / "data", chain=quiet_chain())
        cluster.create(0, cluster.chain.keys[0])
        node = Node(cluster.directory(0), password=PASSWORD, install_handlers=install)
        calls = []
        node.add_route("GET", "/v1/count", lambda request: calls.append(1) or {"n": len(calls)})
        await node.start()
        try:
            status, _, _ = await http(node.rpc_port, "GET", "/v1/count")
            assert status == 200 and calls == [1]

            # (a) a request that is complete only after the server was told to stop
            reader, writer = asyncio.StreamReader(), FakeWriter()
            reader.feed_data(request[:-2])
            waiting = asyncio.ensure_future(node.rpc._serve(reader, writer))
            await asyncio.sleep(0.02)
            assert not waiting.done() and node.rpc._open == 1
            node.rpc._stopped = True  # what stop() does first; the task stands for one a cancellation did not end
            reader.feed_data(request[-2:])
            await asyncio.wait_for(waiting, 5)
            assert calls == [1] and writer.written == [] and writer.transport.is_closing()
            assert node.rpc._open == 0 and not node.rpc._connections
            node.rpc._stopped = False

            # (b) a connection whose task begins after the stop
            await node.rpc.stop()
            reader, writer = asyncio.StreamReader(), FakeWriter()
            reader.feed_data(request)
            reader.feed_eof()
            await asyncio.wait_for(node.rpc._serve(reader, writer), 5)
            assert calls == [1] and writer.written == [] and writer.transport.aborted
            assert node.rpc._open == 0 and not node.rpc._connections

            # a server that is started again answers again
            await node.rpc.start()
            status, _, _ = await http(node.rpc_port, "GET", "/v1/count")
            assert status == 200 and calls == [1, 1]
        finally:
            await node.stop()

    run_loop(scenario())


def test_stop_ends_an_inbound_handshake_that_is_under_way(tmp_path):
    """The task of an inbound connection is asyncio's, not the node's.  Until it has authenticated
    it was in nobody's list, and after ``stop`` it lived on for the handshake time limit."""

    async def scenario():
        timeouts = dataclasses.replace(FAST, handshake_ms=60_000)
        cluster = Cluster(tmp_path / "data", chain=quiet_chain(), timeouts=timeouts)
        node = await cluster.start(0)
        p2p = node.p2p
        reader, writer = await asyncio.open_connection(LOOPBACK, node.p2p_port)  # says nothing
        try:
            await wait_for(lambda: p2p._handshakes == 1, what="the handshake to begin")
            assert len(p2p._accepting) == 1 and p2p._handshakes_from == {LOOPBACK: 1}
            task = next(iter(p2p._accepting))
            started = time.monotonic()
            await cluster.stop_all()
            assert task.done() and not p2p._accepting  # ended by the stop, not by the time limit
            assert p2p._handshakes == 0 and p2p._handshakes_from == {}
            try:
                rest = await asyncio.wait_for(reader.read(-1), 5)  # the node's end of the connection is gone
            except ConnectionError:
                rest = b""
            assert len(rest) <= 200 and time.monotonic() - started < 10
        finally:
            writer.close()

    run_loop(scenario())


def test_a_connection_that_arrives_after_the_stop_takes_no_handshake_slot(tmp_path):
    async def scenario():
        cluster = Cluster(tmp_path / "data", chain=quiet_chain())
        node = await cluster.start(0)
        p2p = node.p2p
        await cluster.stop_all()
        writer = FakeWriter()
        await asyncio.wait_for(p2p._accept(asyncio.StreamReader(), writer), 5)
        assert writer.transport.closed and p2p._handshakes == 0 and not p2p._accepting and not p2p.peers

    run_loop(scenario())


# ==================================================================================================
# 3. the sign guard is free when the driver is closed
# ==================================================================================================


def guard_lock_is_free(node):
    """Whether another process could take the validator's guard file now.

    ``flock`` belongs to an open file, not to a process: a second descriptor in this process is
    refused exactly as one in another process would be.
    """
    name = f"signguard-{node.public_key.hex()}.json.lock"
    fd = os.open(os.path.join(node.layout.guard_dir, name), os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    else:
        fcntl.flock(fd, fcntl.LOCK_UN)
        return True
    finally:
        os.close(fd)


def validator_node(tmp_path):
    cluster = Cluster(tmp_path / "data", chain=quiet_chain())
    cluster.create(0, cluster.chain.keys[0])
    return cluster, Node(cluster.directory(0), password=PASSWORD, install_handlers=install)


def test_closing_a_driver_frees_the_sign_guard_at_once_and_not_when_it_is_collected(tmp_path):
    cluster, node = validator_node(tmp_path)
    try:
        driver = node.driver  # stays referenced: nothing here depends on the garbage collector
        assert not guard_lock_is_free(node)
        driver.close()
        assert guard_lock_is_free(node)
        assert driver.halted is not None and driver.last_signed is None
        driver.close()  # twice is harmless
        with pytest.raises(StorageError):  # and a guard that was closed authorizes nothing
            driver._guard.authorize(1, 0, "prevote", bytes(32))
    finally:
        run_loop(node.stop())
    again = Node(cluster.directory(0), password=PASSWORD, install_handlers=install)
    try:
        assert not guard_lock_is_free(again)
    finally:
        run_loop(again.stop())
    assert guard_lock_is_free(again)


def test_a_driver_that_halts_or_that_cannot_be_built_does_not_keep_the_sign_guard(tmp_path, monkeypatch):
    cluster, node = validator_node(tmp_path)
    try:
        node.driver._halt("a test stopped it")
        assert guard_lock_is_free(node)
    finally:
        run_loop(node.stop())

    def broken(self, height, **kwargs):
        raise StorageError("the log of this height cannot be opened")

    monkeypatch.setattr(ChainDriver, "_new_core", broken)
    with pytest.raises(StorageError) as caught:
        Node(cluster.directory(0), password=PASSWORD, install_handlers=install)
    # The traceback in ``caught`` still refers to the half-built driver; its guard is closed all the same.
    assert caught.value is not None and guard_lock_is_free(node)
    monkeypatch.undo()
    again = Node(cluster.directory(0), password=PASSWORD, install_handlers=install)
    run_loop(again.stop())


# ==================================================================================================
# 4. a block that takes longer to execute than the time-outs
# ==================================================================================================

SLOW_BLOCK_S = 0.5
SLOW_TIMEOUTS = Timeouts(
    propose_ms=100,
    prevote_ms=100,
    precommit_ms=100,
    delta_ms=200,  # the propose time-out passes the execution time in round 3 (700 ms)
    handshake_ms=5000,
    gossip_interval_ms=100,
    status_interval_ms=2000,  # a node that is busy executing is silent; that must not cost it its peers here
    block_request_ms=5000,
    reconnect_min_ms=50,
    reconnect_max_ms=400,
    rpc_request_ms=2000,
)


def slow_installer(executed):
    """The toy handlers, a ``slow`` transaction, and an end-of-block step that takes ``SLOW_BLOCK_S``
    in the block that holds it: the place of a large tally.  ``executed`` gets one entry for every
    time this node executes such a block."""

    def slow(state, ctx):
        if set(ctx.tx.payload) != {"n"} or state.get("slow/pending") is not None or state.get("slow/done") is not None:
            raise ValidationError("the slow step is asked for once")
        state.set("slow/pending", 1)

    def end(state, ctx):
        if state.get("slow/pending") is not None:
            executed.append((ctx.height, ctx.proposer, ctx.time_ms))
            time.sleep(SLOW_BLOCK_S)  # blocks this node's loop, as counting a large election does
            state.delete("slow/pending")
            state.set("slow/done", ctx.height)

    def installer(app):
        install(app)
        app.register("slow", slow, signed=False)
        app.on_end_block(end)

    return installer


class ThreadNode:
    """A node on an event loop of its own, in a thread of its own.

    Four nodes on one loop would hide what is tested: while one of them executes, the timers of
    the others could not fire.  ``time.sleep`` lets the other threads run, so here a node that is
    busy is overtaken by the time-outs of the others exactly as in four processes.
    """

    def __init__(self, directory, installer):
        self.directory, self.installer = directory, installer
        self.node = self.loop = self.error = self._stop = None
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self._main, daemon=True)

    def _main(self):
        try:
            asyncio.run(self._run())
        except BaseException as exc:  # noqa: BLE001 - handed to the test
            self.error = exc
        finally:
            self.ready.set()

    async def _run(self):
        self.loop = asyncio.get_running_loop()
        self._stop = asyncio.Event()
        self.node = Node(self.directory, password=PASSWORD, install_handlers=self.installer)
        try:
            await self.node.start()
            self.ready.set()
            await self._stop.wait()
        finally:
            await self.node.stop()

    def start(self):
        self.thread.start()
        assert self.ready.wait(60), "the node did not start"
        if self.error is not None:
            raise self.error
        return self

    def call(self, function, *args):
        """Run ``function`` on the node's loop and return what it returns."""
        future = concurrent.futures.Future()

        def step():
            try:
                future.set_result(function(*args))
            except BaseException as exc:  # noqa: BLE001
                future.set_exception(exc)

        self.loop.call_soon_threadsafe(step)
        return future.result(60)

    def stop(self):
        if self.loop is not None and self._stop is not None and self.thread.is_alive():
            self.loop.call_soon_threadsafe(self._stop.set)
        self.thread.join(60)
        assert not self.thread.is_alive(), "the node did not stop"


def test_a_block_that_takes_longer_to_execute_than_the_timeouts_is_committed_and_the_chain_goes_on(tmp_path):
    """Four validators.  Building the block takes its proposer longer than the others wait for a
    proposal, so round 0 fails, and the next rounds too.  The time-outs grow with every round;
    when the propose time-out is longer than the execution the block is proposed in time, every
    validator executes it once, and it is committed.  Nobody executes a block twice (not once per
    round, and not again when it is committed), and the heights after it come at the usual pace."""
    assert SLOW_BLOCK_S * 1000 > SLOW_TIMEOUTS.propose_ms + SLOW_TIMEOUTS.prevote_ms + SLOW_TIMEOUTS.precommit_ms
    chain = Chain()
    cluster = Cluster(tmp_path / "data", chain=chain, timeouts=SLOW_TIMEOUTS)
    executed = {name: [] for name in range(4)}
    nodes = {}
    try:
        for name in range(4):
            peers = tuple(PeerConfig(LOOPBACK, n.node.p2p_port, n.node.public_key) for n in nodes.values())
            cluster.create(name, chain.keys[name], peers=peers)
            nodes[name] = ThreadNode(cluster.directory(name), slow_installer(executed[name])).start()

        def heights():
            return [n.call(lambda node=n.node: node.height) for n in nodes.values()]

        def wait(condition, what, timeout=120.0):
            deadline = time.monotonic() + timeout
            while not condition():
                failures = [n.node.failure for n in nodes.values() if n.node.failure is not None]
                assert not failures, failures
                assert time.monotonic() < deadline, f"timed out waiting for {what}; heights {heights()}"
                time.sleep(0.05)

        wait(lambda: min(heights()) >= 2, "the chain to start")
        nodes[0].call(nodes[0].node.submit_tx, unsigned_tx(chain.chain_id, "slow", {"n": 1}))

        def done():
            return [n.call(lambda node=n.node: node.driver.app.state.get("slow/done")) for n in nodes.values()]

        wait(lambda: all(height is not None for height in done()), "the slow block on every node")
        slow_height = done()[0]
        assert done() == [slow_height] * 4
        wait(lambda: min(heights()) >= slow_height + 3, "three more blocks")  # the chain goes on

        def stored_at(n, height):
            return n.call(lambda: (n.node.driver.store.get_block(height), n.node.driver.store.get_commit(height)))

        block, commit = stored_at(nodes[0], slow_height)
        assert all(stored_at(n, slow_height)[0].hash() == block.hash() for n in nodes.values())
        # The time-outs really were too short: the block did not get through in the round it was first built in.
        assert commit.round >= 1, commit.round
        committed = (slow_height, block.header.proposer, block.header.time_ms)
        for name, runs in executed.items():
            assert len(runs) == len(set(runs)), (name, runs)  # no block was executed twice by one node
            assert runs.count(committed) == 1, (name, runs)  # the committed one exactly once, by every node
            assert all(height == slow_height for height, _, _ in runs)
        # ... and after it the blocks are fast again: none of them holds the slow step.
        later = stored_at(nodes[0], slow_height + 2)[1]
        assert later.round == 0 or later.round < commit.round
    finally:
        for n in nodes.values():
            n.stop()
    for n in nodes.values():
        assert n.error is None and n.node.failure is None


# ==================================================================================================
# 5. real processes (slow)
# ==================================================================================================


def start_process(site, *more):
    """``medivote node run`` over the site's data directory; returns the process and its HTTP port."""
    process = Process(site, *more)
    try:
        port = int(process.value("rpc").rsplit(":", 1)[1])
    except BaseException:
        process.proc.kill()
        raise
    return process, port


@pytest.mark.slow
def test_a_second_node_on_a_data_directory_in_use_is_refused_and_the_first_is_unharmed(capsys, site):
    site.init(capsys)
    first, port = start_process(site)
    try:
        until(lambda: json.loads(fetch(port, "GET", "/v1/status")[2])["height"] >= 2, what="two blocks")
        env = {**os.environ, "PYTHONPATH": str(site.data.parent.parent), "PYTHONUNBUFFERED": "1"}
        env["PYTHONPATH"] = os.pathsep.join(p for p in sys.path if p)
        second = subprocess.run(
            [sys.executable, "-m", "medivote", "node", "run", str(site.data), "--password-file", str(site.pw)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, env=env, cwd=str(site.data.parent),
        )  # fmt: skip
        assert second.returncode not in (0, None) and second.returncode > 0, second
        assert second.stdout == "" and "Traceback" not in second.stderr, second.stderr
        lines = [line for line in second.stderr.splitlines() if line.strip()]
        assert len(lines) == 1 and lines[0].startswith("medivote: error:"), second.stderr
        # the first one never noticed: it still decides blocks, answers, and stops cleanly
        assert first.proc.poll() is None
        height = json.loads(fetch(port, "GET", "/v1/status")[2])["height"]
        until(lambda: json.loads(fetch(port, "GET", "/v1/status")[2])["height"] >= height + 3, what="three more blocks")
        code, err = first.stop(signal.SIGTERM)
    finally:
        first.proc.kill()
    assert code == 0 and "Traceback" not in err and "error" not in err, err
    assert stored(site) >= height + 3


def signed_by_the_validator(site):
    """Everything the disk says the validator signed: ``{(height, round, step): digest hex}``.

    From the sign guard (its last signature) and from the write-ahead logs that are there (the
    height in progress, and the one before it until the next block)."""
    layout = open_data_dir(site.data)
    genesis, me = site.chain.genesis, site.validator.public_key
    slots = {}
    guard = SignGuard(os.path.join(layout.guard_dir, f"signguard-{me.hex()}.json"))
    try:
        last = guard.last
    finally:
        guard.close()
    if last is not None:
        slots[(last.height, last.round, last.step)] = last.digest.hex()
    for name in sorted(os.listdir(layout.guard_dir)):
        if not (name.startswith(f"wal-{me.hex()}-") and name.endswith(".log")):
            continue
        height = int(name[len(f"wal-{me.hex()}-") : -len(".log")])
        log = WriteAheadLog(os.path.join(layout.guard_dir, name), max_value_bytes=genesis.params.max_block_bytes)
        try:
            records = log.begin(genesis.chain_id, height, me)
        finally:
            log.close()
        for record in wal_signed_slots(records, genesis.chain_id, height, me):
            slot = (record.height, record.round, record.step)
            assert slots.setdefault(slot, record.digest.hex()) == record.digest.hex(), slot  # log and guard agree
    return slots


def block_hashes(site):
    layout = open_data_dir(site.data)
    store = BlockStore(layout.blocks_dir, site.chain.genesis)
    try:
        return {height: store.get_block(height).hash().hex() for height in range(1, store.height + 1)}
    finally:
        store.close()


SIGTERM_ROUNDS = 20
STOP_BOUND_S = 20.0


@pytest.mark.slow
def test_sigterm_at_random_moments_under_load_ends_with_status_0_and_never_two_signatures_for_a_slot(capsys, site):
    """Twenty times: start the node, load it, SIGTERM at a random moment, look at the disk.

    A one-validator chain decides a block every 50 ms, so the signal falls anywhere between a
    proposal, the two votes, the store and the snapshot.  After every stop the sign guard and the
    write-ahead logs say what the validator signed; over all twenty runs no slot ever has two
    different digests and no height two different blocks, the process always ends with status 0
    within the bound, and the node always starts again and goes on."""
    site.init(capsys)
    seed = int.from_bytes(os.urandom(4), "big")
    rng = random.Random(seed)  # test code: which moments were tried is in the failure message
    slots, blocks, longest = {}, {}, 0.0
    for attempt in range(SIGTERM_ROUNDS):
        note = f"attempt {attempt}, seed {seed}"
        process, port = start_process(site)
        stop_load = threading.Event()

        def load():
            n = 0
            while not stop_load.is_set():
                n += 1
                try:
                    _, tx = site.chain.create_tx(f"load-{attempt}-{n}")
                    fetch(port, "POST", "/v1/txs", {"tx": tx.encode().hex()}, timeout=2.0)
                    fetch(port, "GET", "/v1/elections", timeout=2.0)
                except Exception:  # noqa: BLE001 - the node is being stopped under it
                    pass

        loader = threading.Thread(target=load, daemon=True)
        loader.start()
        try:
            time.sleep(rng.uniform(0.0, 0.6))
            started = time.monotonic()
            code, err = process.stop(signal.SIGTERM)
            took = time.monotonic() - started
        finally:
            stop_load.set()
            process.proc.kill()
            loader.join(10)
        longest = max(longest, took)
        assert code == 0, (note, code, err)
        assert "Traceback" not in err, (note, err)
        assert took < STOP_BOUND_S, (note, took)
        height = stored(site)  # the store verifies, the guard fits it, every lock is free
        for slot, digest in signed_by_the_validator(site).items():
            assert slots.setdefault(slot, digest) == digest, (note, slot)  # never a second message in a slot
        for at, block_hash in block_hashes(site).items():
            assert blocks.setdefault(at, block_hash) == block_hash, (note, at)  # and never a second block at a height
        assert height == max(blocks, default=0)
    assert len(blocks) >= SIGTERM_ROUNDS  # every run added blocks: the node always went on
    assert longest < STOP_BOUND_S


# ==================================================================================================
# 6. a client that connects in the moment of the stop
# ==================================================================================================


@pytest.mark.parametrize("turns", [1, 2])
@pytest.mark.parametrize("which", ["rpc", "p2p"])
def test_a_connection_accepted_in_the_turn_before_the_stop_is_closed_properly(tmp_path, monkeypatch, which, turns):
    """asyncio accepts a connection in one turn of the loop and builds its transport in the next.

    A listener that is closed between the two leaves a half-built transport that nobody closes:
    Python 3.13 then prints "Exception ignored in ... __del__" and a traceback when the object is
    collected, Python 3.11 and 3.12 warn of an unclosed transport.  (A real node under load did
    that on SIGTERM.)  The node stops accepting first and closes its listeners one turn later.
    """
    import gc
    import socket
    import warnings

    unraisable = []
    monkeypatch.setattr(sys, "unraisablehook", lambda info: unraisable.append((info.exc_type, str(info.exc_value))))

    async def scenario():
        cluster = Cluster(tmp_path / "data", chain=quiet_chain())
        node = await cluster.start(0)
        port = node.rpc_port if which == "rpc" else node.p2p_port
        client = socket.create_connection((LOOPBACK, port))  # blocking: complete, and waiting to be accepted
        try:
            # Two turns: in the first the loop sees the connection, in the second our step is queued
            # ahead of the task that will build the transport, so the stop runs exactly in between.
            # One turn: the loop sees the connection in the very turn in which the stop begins.
            for _ in range(turns):
                await asyncio.sleep(0)
            await (node.rpc.stop() if which == "rpc" else node.p2p.stop())
            await cluster.stop_all()
            for _ in range(5):
                await asyncio.sleep(0)
            client.settimeout(5)
            try:
                assert client.recv(100) == b""  # the node's end is closed (or reset), not left open
            except ConnectionError:
                pass
        finally:
            client.close()

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        run_loop(scenario())
        gc.collect()
    leaked = [str(w.message) for w in caught if issubclass(w.category, ResourceWarning) and "transport" in str(w.message)]
    assert unraisable == [] and leaked == []


# ---------------------------------------------------------------------------
# the consensus log of a height that does not decide
# ---------------------------------------------------------------------------


def timers_of(actions):
    return [a.timeout for a in actions if isinstance(a, ScheduleTimeout)]


def nil_round(toy, driver, others, round_, pending):
    """The other three vote nil twice in ``round_``; time-outs are fired until the node has left the round."""
    for vote_type in (PREVOTE, PRECOMMIT):
        for vote in votes_for(toy, vote_type, None, others, round_=round_, height=1, nil=True):
            pending += timers_of(driver.on_message(vote))
    for _ in range(100):
        if driver.core.round != round_ or not pending:
            break
        pending += timers_of(driver.on_timeout(pending.pop(0)))
    assert driver.core.round == round_ + 1


def test_the_log_of_a_height_that_does_not_decide_grows_by_its_rounds_and_a_node_alone_writes_nothing(bench, toy4):
    # Left open in round 5: "the consensus log grows without bound for a height that never decides".
    # It is not capped (a cap would turn a height that is slow to decide into one that cannot be
    # decided).  What bounds it instead, and what this pins down:
    #  1. no round ends without a quorum, so a validator that waits alone writes nothing more,
    #     however long it waits and however many of its time-outs end;
    #  2. with a quorum that does not decide, a round adds a bounded number of bytes that does not
    #     grow with the round, and every round lasts ``delta_ms`` longer than the one before: after
    #     a time T the log holds about sqrt(2 T / (3 delta_ms)) rounds, not T / time-out.
    me = toy4.keys[0]
    others = [k for k in toy4.keys if k is not me]

    alone = bench.driver(toy4, key=me, name="alone")
    pending = timers_of(alone.start())
    sizes = []
    for _ in range(40):
        fired, pending = pending, []
        for timeout in fired:
            pending += timers_of(alone.on_timeout(timeout))
        sizes.append(os.path.getsize(alone.wal_path))
    assert alone.core.round == 0
    assert len(set(sizes[2:])) == 1 and not pending  # nothing more is written, and no time-out is left to end

    busy = bench.driver(toy4, key=me, name="busy")
    pending = timers_of(busy.start())
    sizes = [os.path.getsize(busy.wal_path)]
    for round_ in range(24):
        nil_round(toy4, busy, others, round_, pending)
        sizes.append(os.path.getsize(busy.wal_path))
    growth = [after - before for before, after in zip(sizes, sizes[1:])]
    # four validators take turns, so rounds four apart write the same, give or take the digits of
    # the round number; the node's own proposal (one small block here) is the largest entry
    assert all(abs(later - earlier) <= 16 for earlier, later in zip(growth[4:12], growth[12:20])), growth
    assert 0 < min(growth) and max(growth) < 4096, growth
    assert busy.core.round == 24 and busy.height == 0


# ---------------------------------------------------------------------------
# how many counts one block may have to carry
# ---------------------------------------------------------------------------

from .test_election_decrypt import RANKED  # noqa: E402
from .test_election_support import World  # noqa: E402


def two_elections_closed_on_one_chain():
    """Two elections on one chain, both closed and waiting for their last decryption parts."""
    first = World(label="count-a", opens_in=1_000_000)
    second = World(label="count-b", opens_in=1_000_000)
    try:
        first.setup()
        second.app, second.prev = first.app, first.prev
        second.setup()
        first.prev = second.prev
        first.open().vote(RANKED)  # the opening time is the same for both
        second.prev = first.prev
        second.vote(RANKED)
        first.prev = second.prev
        first.close()  # and so is the closing time
        second.prev = first.prev
    except AssertionError as error:  # not what the test below is about
        raise RuntimeError("the two elections could not be set up") from error
    if (first.status(), second.status()) != ("closed", "closed") or first.app is not second.app:
        raise RuntimeError("the two elections are not both closed on one chain")
    return first, second


def last_parts(*worlds):
    return [world.tx_decrypt(i) for world in worlds for i in (1, 2)]


def test_two_elections_whose_decryption_completes_in_one_block_are_both_counted_in_it():
    # What is: the count is not put off, so one block carries as many counts as elections complete
    # in it (docs/TRANSACTIONS.md, section 11, "The bound").
    first, second = two_elections_closed_on_one_chain()
    first.block(last_parts(first, second))
    assert first.status() == second.status() == "tallied"
    assert first.meta()["finished_height"] == second.meta()["finished_height"] == first.app.height


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="BREAKING NEEDED: one block carries every count that completes in it (up to 64, about two minutes"
    " of execution); counting one election a block changes finished_height, which the audit recomputes",
)
def test_a_block_carries_one_count_and_the_next_election_is_counted_in_the_next_block():
    first, second = two_elections_closed_on_one_chain()
    first.block(last_parts(first, second))
    assert sorted((first.status(), second.status())) == ["closed", "tallied"]
    first.block()
    assert first.status() == second.status() == "tallied"
    assert abs(first.meta()["finished_height"] - second.meta()["finished_height"]) == 1
