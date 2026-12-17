"""Independent review of the node and the chain runtime under it (round 5).

Each test here tries to break one thing the node promises: the HTTP interface, the
validation budget of the driver, the application's work limit and replay window, the
mempool's memory of refusals, the two files that stop a validator from signing twice,
and the lock table of the sign guard.  A test that names a fix says what was wrong.
"""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import gc
import json
import os
import random
import sys
import threading
import time

import pytest

import medivote.chain.tx as tx_module
from medivote.chain.app import ChainApp
from medivote.chain.commit import PRECOMMIT, PREVOTE
from medivote.chain.consensus import Broadcast, Proposal, Vote
from medivote.chain.consensus import signguard as sg
from medivote.chain.consensus.signguard import RestoreMarker, SignGuard, write_restore_marker
from medivote.chain.genesis import MAX_BLOCK_COST_LIMIT, ChainParams, Genesis
from medivote.chain.mempool import Mempool, MempoolFull
from medivote.chain.tx import Tx, unsigned_tx
from medivote.errors import ChainError, StorageError, ValidationError
from medivote.node.config import Limits, NodeConfig
from medivote.node.layout import open_data_dir
from medivote.node.rpc import RpcError
from medivote.node.service import Node

from .test_chain_app import Toy, generous_app, heavy, heavy_cost, heavy_tx, kv_set, counter_bump, end_block, work_toy
from .test_chain_driver import (  # noqa: F401  (bench is a fixture)
    FAST as CONSENSUS_FAST,
    INTERVAL,
    START,
    bench,
    broadcasts,
    proposal_for,
    proposer_key,
    reference_chain,
    votes_for,
)
from .test_cli_main import run as cli_run
from .test_node_support import FAST, LOOPBACK, PARAMS, PASSWORD, Chain, Cluster, get_json, http, install, wait_for

try:
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]


def run(coro):
    return asyncio.run(coro)


def forged(toy, n, type_="kv_set"):
    """A signed transaction of the administrator whose signature is wrong, and new for every ``n``."""
    payload = {"key": "k", "nonce": 0, "value": n}
    return Tx(toy.chain_id, type_, payload, toy.admin.public_key, n.to_bytes(8, "big") * 8)


@pytest.fixture
def verifications(monkeypatch):
    """Counts every signature check of a transaction envelope."""
    calls = []
    real = tx_module.sigs.verify

    def counting(*args, **kwargs):
        calls.append(1)
        return real(*args, **kwargs)

    monkeypatch.setattr(tx_module.sigs, "verify", counting)
    return calls


# ==================================================================================
# the driver: what a submission may cost
# ==================================================================================


def test_the_validation_budget_is_asked_before_a_signature_is_checked(bench, verifications):
    """FIXED.  ``submit_tx`` verified the signature of every signed transaction before it asked its
    budget, so signatures that were wrong in a new way every time cost a verification each, budget or not."""
    toy = Toy()
    driver = bench.driver(toy, key=None, check_budget=3)
    refused, later = 0, []
    for n in range(40):
        tx = forged(toy, n)
        try:
            driver.submit_tx(tx)
        except MempoolFull:
            later.append(tx)
        except ValidationError as exc:
            assert "signature is invalid" in str(exc)
            refused += 1
    assert refused == 3 and len(later) == 37
    assert len(verifications) == 3  # the budget, not the number of submissions
    assert all(driver.mempool.rejected_by_id(tx.tx_id) is None for tx in later)  # not judged: not remembered
    # The same for a type nobody registered (no cost is known for it: it counts as one unit).
    driver.on_block(*reference_chain(toy, 1)[0])
    del verifications[:]
    outcomes = []
    for n in range(40):
        try:
            driver.submit_tx(forged(toy, 100 + n, type_="no_such_type"))
        except MempoolFull:
            outcomes.append("later")
        except ValidationError:
            outcomes.append("refused")
    assert outcomes == ["refused"] * 3 + ["later"] * 37 and len(verifications) <= 3


def test_what_the_budget_turned_away_is_judged_after_the_next_block_and_a_real_transaction_is_not_censored(bench):
    toy = Toy()
    driver = bench.driver(toy, key=None, check_budget=2)
    real = toy.kv("k0", 0, 0)
    # Somebody else's forgeries of the very transaction come first and use the budget up.
    copies = [Tx(real.chain_id, real.type, real.payload, real.signer, bytes([n]) * 64) for n in (1, 2)]
    for copy in copies:
        assert copy.content_id == real.content_id and copy.tx_id != real.tx_id
        with pytest.raises(ValidationError, match="signature is invalid"):
            driver.submit_tx(copy)
    with pytest.raises(MempoolFull, match="before the next block"):
        driver.submit_tx(real)
    assert driver.mempool.rejected_reason(real) is None  # neither the budget nor the forgeries count against it
    bench.clock.now += INTERVAL  # a block interval later, without a block
    driver.submit_tx(real)
    assert real in driver.mempool
    for copy in copies:  # the forgeries stay refused, each by its own bytes
        with pytest.raises(ValidationError):
            driver.submit_tx(copy)
    assert len(driver.mempool) == 1


def test_a_refusal_for_a_reason_that_passes_does_not_outlive_the_block_that_removes_the_reason(bench):
    """The reject cache cannot censor: a transaction that is early is refused until the next block only."""
    toy = Toy()
    driver = bench.driver(toy, key=None)
    second = toy.kv("k1", 1, 1)  # nonce 1: valid only after the transaction with nonce 0
    with pytest.raises(ValidationError, match="wrong nonce"):
        driver.submit_tx(second)
    with pytest.raises(ValidationError, match="rejected recently"):
        driver.submit_tx(second)
    resigned = toy.kv("k1", 1, 1)
    assert resigned.content_id == second.content_id
    chain = reference_chain(toy, 1)  # block 1 holds the transaction with nonce 0
    driver.on_block(*chain[0])
    driver.submit_tx(second)
    assert second in driver.mempool and driver.mempool.rejected_reason(second) is None


def test_the_memory_of_refusals_is_bounded_whatever_is_refused_in_whatever_order():
    toy = Toy()
    rng = random.Random(5)
    pool = Mempool(max_rejects=7)
    made = []
    for step in range(600):
        kind = rng.randrange(4)
        if kind == 0 or not made:
            tx = toy.kv(f"k{rng.randrange(6)}", step, rng.randrange(3))  # a real signature
        elif kind == 1:
            tx = forged(toy, rng.randrange(12))
        elif kind == 2:
            tx = toy.bump(f"c{rng.randrange(6)}", rng.randrange(3))  # unsigned
        else:
            tx = rng.choice(made)  # refused again
        made.append(tx)
        pool.remember_reject(tx, "x" * 10_000)
        assert len(pool._rejects) <= 7
        assert len(pool._rejected_tx_ids) <= len(pool._rejects)  # no id is kept for a forgotten refusal
        assert all(len(reason) <= 200 for reason, _ in pool._rejects.values())
        assert pool.rejected_by_id(tx.tx_id) is not None
    pool.forget_rejects()
    assert not pool._rejects and not pool._rejected_tx_ids


def test_a_forgery_never_gets_the_transaction_it_imitates_refused_or_remembered(bench):
    toy = Toy()
    driver = bench.driver(toy, key=None)
    real = toy.kv("k0", 0, 0)
    fake = Tx(real.chain_id, real.type, real.payload, real.signer, bytes(64))
    with pytest.raises(ValidationError, match="signature is invalid"):
        driver.submit_tx(fake)
    driver.submit_tx(real)  # at once, not after the next block
    assert driver.mempool.get(real.content_id) == real
    with pytest.raises(ValidationError):  # and the forgery does not ride on the queued one either
        driver.submit_tx(fake)
    assert driver.mempool.get(fake.tx_id) is None


def test_checking_again_after_a_block_costs_the_same_however_large_the_pool_is(bench):
    toy = work_toy(limit=1000, per_block=100)
    ran = []

    def counted(state, ctx):
        ran.append(ctx.tx.payload["n"])

    def app():
        made = toy.app()
        made.register("heavy", counted, signed=False, cost=1)
        return made

    per_block = {}
    for size in (64, 640):  # both larger than three blocks' worth of checks
        driver = bench.driver(toy, key=None, app=app(), name=f"pool-{size}")
        for n in range(size):
            driver.submit_tx(heavy_tx(toy, n))
        seen = set()
        counts = []
        for block, commit in reference_chain(toy, 3):
            ran.clear()
            driver.on_block(block, commit)
            counts.append(len(ran))
            assert not seen & set(ran)  # nothing is checked twice before everything was checked once
            seen |= set(ran)
        per_block[size] = counts
        assert len(driver.mempool) == size
    assert per_block[64] == per_block[640] == [16, 16, 16]  # sixteen a block, not a share of the pool


def test_the_pool_is_bounded_in_number_and_in_bytes_and_says_so(bench):
    toy = Toy()
    driver = bench.driver(toy, key=None, mempool=Mempool(max_txs=3, max_bytes=10_000), name="count")
    for n in range(3):
        driver.submit_tx(toy.bump(f"c{n}", 1))
    with pytest.raises(MempoolFull):
        driver.submit_tx(toy.bump("c9", 1))
    assert len(driver.mempool) == 3 and driver.mempool.rejected_reason(toy.bump("c9", 1)) is None
    size = len(toy.bump("d0", 1).encode())
    small = bench.driver(toy, key=None, mempool=Mempool(max_txs=100, max_bytes=2 * size), name="bytes")
    small.submit_tx(toy.bump("d0", 1))
    small.submit_tx(toy.bump("d1", 1))
    with pytest.raises(MempoolFull):
        small.submit_tx(toy.bump("d2", 1))
    assert small.mempool.total_bytes == 2 * size


# ==================================================================================
# the application: work limit, replay window, no partial state, one state for all
# ==================================================================================


def test_the_work_limit_is_exact_and_no_validator_executes_a_block_over_it(bench):
    toy = work_toy(limit=100)
    builder = generous_app(toy)  # a proposer that ignores the limit
    ran = []

    def counted(state, ctx):  # what the builder's handler does, and it says that it ran
        ran.append(ctx.tx.payload["n"])
        state.set("heavy/" + str(ctx.tx.payload["n"]), True)

    def strict():
        app = toy.app()
        app.register("heavy", counted, signed=False, cost=heavy_cost)
        return app

    exactly = toy.build(builder, [heavy_tx(toy, 0, cost=60), heavy_tx(toy, 1, cost=40)], time_ms=START)
    one_over = toy.build(builder, [heavy_tx(toy, 0, cost=60), heavy_tx(toy, 1, cost=41)], time_ms=START)
    cheap = [heavy_tx(toy, n, cost=1) for n in range(99)] + [heavy_tx(toy, 99, cost=2)]  # 100 transactions, 101
    many = toy.build(builder, cheap, time_ms=START)
    assert len(one_over.txs) == 2 and len(many.txs) == 100 and len(exactly.txs) == 2
    app = strict()
    for over in (one_over, many):
        ran.clear()
        with pytest.raises(ChainError, match="max_block_cost"):
            app.validate_block(over, prev_hash=toy.genesis.hash())
        with pytest.raises(ChainError, match="max_block_cost"):
            app.apply_block(over)
        with pytest.raises(ChainError, match="max_block_cost"):
            app.validate_proposal(over, prev_hash=toy.genesis.hash(), now_ms=START)
        assert ran == []  # refused before a single handler ran
    assert app.height == 0 and app.state_root == ChainApp(toy.genesis).state_root
    app.apply_block(exactly)
    assert app.height == 1 and ran == [0, 1]

    # An honest proposer never builds one, whatever its mempool holds.
    driver = bench.driver(toy, key=proposer_key(toy, 1), app=strict())
    for n in range(30):
        driver.submit_tx(heavy_tx(toy, n, cost=7 + n % 5))
    from medivote.chain.block import Block

    block = Block.decode(driver.make_value(1, 0), max_bytes=toy.genesis.params.max_block_bytes)
    assert 0 < driver.app.block_cost(block.txs) <= 100


@pytest.mark.parametrize("bad", [0, -1, True, 1.5, "7", None, 2**53])
def test_a_cost_that_is_not_a_positive_integer_makes_the_block_invalid_on_every_node(bad):
    toy = work_toy(limit=100)
    builder = generous_app(toy)
    block = toy.build(builder, [heavy_tx(toy, 0, cost=10)], time_ms=START)
    app = toy.app()
    app.register("heavy", heavy, signed=False, cost=lambda tx: bad)
    with pytest.raises(ChainError):
        app.validate_block(block, prev_hash=toy.genesis.hash())
    with pytest.raises(ValidationError):
        app.check_tx(heavy_tx(toy, 0, cost=10))
    assert app.height == 0


def test_the_replay_window_is_exact_at_both_edges_for_blocks_for_the_mempool_and_after_a_restart(bench):
    toy = work_toy(limit=1000)
    window = 2

    def strict_app():
        app = toy.app(replay_window=window)
        app.register("heavy", heavy, signed=False, cost=1)  # a handler that accepts a replay itself
        return app

    strict = strict_app()
    loose = ChainApp(toy.genesis, replay_window=0)  # a proposer that puts a replay into its block
    loose.register("kv_set", kv_set, signed=True)
    loose.register("counter_bump", counter_bump, signed=False)
    loose.register("heavy", heavy, signed=False, cost=1)
    loose.on_end_block(end_block)
    replayed = heavy_tx(toy, 7)
    prev = toy.extend(loose, [replayed], None, time_ms=START)  # block 1 holds it
    strict.apply_block(prev[0])
    stored = [prev]
    # The rule: block h is invalid if it holds the content of a transaction of blocks h-window .. h-1.
    for height in range(2, 9):
        with_replay = toy.build(loose, [replayed], prev)
        assert with_replay.txs == (replayed,)
        last_holder = max(h for h, (block, _) in enumerate(stored, start=1) if replayed in block.txs)
        inside = height - window <= last_holder <= height - 1
        if inside:
            with pytest.raises(ChainError, match="already in block"):
                strict.validate_block(with_replay, prev_hash=prev[0].hash())
            with pytest.raises(ValidationError, match="already in a block"):
                strict.check_tx(replayed)
            assert strict.committed_height(replayed) == last_holder
            rejected = []
            built = toy.build(strict, [replayed], prev, rejected=rejected)
            assert built.txs == () and rejected == [replayed]
            prev = toy.extend(loose, [], prev)  # an empty block instead
        else:
            strict.check_tx(replayed)
            strict.validate_block(with_replay, prev_hash=prev[0].hash())
            assert strict.committed_height(replayed) is None
            prev = toy.extend(loose, [replayed], prev)
        strict.apply_block(prev[0])
        stored.append(prev)
        # A node that restarts over these blocks judges the next block exactly like the one that ran them.
        driver = bench.driver(toy, key=None, app=strict_app(), name=f"restart-{height}", snapshots=False)
        for block, commit in stored:
            driver.on_block(block, commit)
        bench.close(driver)
        again = bench.driver(toy, key=None, app=strict_app(), name=f"restart-{height}", snapshots=False)
        assert again.height == height
        assert again.app.committed_height(replayed) == strict.committed_height(replayed)
        bench.close(again)
    holders = [h for h, (block, _) in enumerate(stored, start=1) if replayed in block.txs]
    assert holders == [1, 4, 7]  # refused for exactly two blocks each time, accepted in the third


def test_a_block_with_a_failing_transaction_leaves_nothing_behind_not_even_from_the_ones_before_it():
    toy = work_toy(limit=1000)

    def writes_then_fails(state, ctx):
        state.set("heavy/partial", ctx.tx.payload["n"])
        state.delete("meta/blocks")
        if ctx.tx.payload.get("fail"):
            raise ValidationError("no")

    def make(handler):
        app = toy.app()
        app.register("heavy", handler, signed=False, cost=1)
        return app

    def accepts(state, ctx):
        state.set("heavy/partial", ctx.tx.payload["n"])

    builder, app = make(accepts), make(writes_then_fails)
    first = toy.extend(builder, [toy.bump("c", 1)], None, time_ms=START)
    app.apply_block(first[0])
    root, snapshot = app.state_root, app.state.get("meta/blocks")
    bad = toy.build(builder, [toy.bump("c", 2), toy.kv("k", "v", 0), heavy_tx(toy, 1, fail=True)], first)
    for attempt in (app.validate_block, lambda block, prev_hash: app.apply_block(block)):
        with pytest.raises(ChainError, match="transaction 2 is invalid"):
            attempt(bad, prev_hash=first[0].hash())
        assert app.height == 1 and app.state_root == root
        assert app.state.get("counter/c") == 1 and app.state.get("kv/k") is None
        assert app.state.get("heavy/partial") is None and app.state.get("meta/blocks") == snapshot
    with pytest.raises(ValidationError):
        app.check_tx(heavy_tx(toy, 2, fail=True))
    assert app.state_root == root
    # and the application is not left unable to go on
    good = toy.build(builder, [toy.bump("c", 2)], first)
    app.apply_block(good)
    assert app.state.get("counter/c") == 2 and app.height == 2


def test_the_state_root_is_the_same_on_every_node_whatever_its_mempool_held(bench):
    toy = Toy()
    chain = reference_chain(toy, 5)
    quiet = bench.driver(toy, key=None, name="quiet")
    busy = bench.driver(toy, key=None, name="busy", check_budget=1000)
    rng = random.Random(11)
    for height, (block, commit) in enumerate(chain, start=1):
        for n in range(30):  # valid, stale, early, forged, unknown: whatever comes
            junk = rng.choice(
                [
                    toy.bump("c", rng.randrange(8)),
                    toy.bump(f"x{n}", 1),
                    toy.kv(f"k{rng.randrange(8)}", n, rng.randrange(8)),
                    forged(toy, 1000 * height + n),
                    unsigned_tx(toy.chain_id, "no_such_type", {"n": n}),
                ]
            )
            with contextlib.suppress(ValidationError):
                busy.submit_tx(junk)
        quiet.on_block(block, commit)
        busy.on_block(block, commit)
        assert busy.app.state_root == quiet.app.state_root == block.header.state_root
        assert busy.store.tip_hash == quiet.store.tip_hash
    assert len(busy.mempool) > 0 and len(quiet.mempool) == 0


# ==================================================================================
# HTTP: one request per connection, one grammar, nothing reflected, nobody else's site
# ==================================================================================

QUICK = dataclasses.replace(FAST, rpc_request_ms=400)


@contextlib.asynccontextmanager
async def one_node(tmp_path, n=1, **config):
    """A validator that decides alone (or the first of ``n``), with its API."""
    chain = Chain(n=n)
    cluster = Cluster(tmp_path / "data", chain=chain, timeouts=QUICK)
    node = await cluster.start(0, **config)
    try:
        yield node, chain
    finally:
        await cluster.stop_all()


async def raw(port, data):
    """Send ``data`` as it is, half-close, read everything.  ``(status, headers, body, all bytes)``."""
    reader, writer = await asyncio.open_connection(LOOPBACK, port)
    try:
        writer.write(data)
        await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()
        answer = await asyncio.wait_for(reader.read(-1), 10)
    finally:
        writer.close()
    head, _, body = answer.partition(b"\r\n\r\n")
    lines = head.decode("ascii").split("\r\n")
    headers = {k.lower(): v for k, v in (line.split(": ", 1) for line in lines[1:])}
    return int(lines[0].split(" ")[1]), headers, body, answer


def request(line, *headers, body=b"", host="Host: localhost"):
    return ("\r\n".join([line, *([host] if host else []), *headers]) + "\r\n\r\n").encode("latin-1") + body


POSTED = b'{"tx":"00"}'
MALFORMED = {
    # -- where a request ends: this server and a proxy in front of it must never disagree
    "two equal Content-Length": (request("POST /v1/txs HTTP/1.1", "Content-Length: 11", "Content-Length: 11", body=POSTED), 400),
    "two Content-Length, other case": (request("POST /v1/txs HTTP/1.1", "Content-Length: 11", "content-length: 0", body=POSTED), 400),
    "a list in Content-Length": (request("POST /v1/txs HTTP/1.1", "Content-Length: 11, 11", body=POSTED), 400),
    "a signed Content-Length": (request("POST /v1/txs HTTP/1.1", "Content-Length: +11", body=POSTED), 400),
    "a negative Content-Length": (request("POST /v1/txs HTTP/1.1", "Content-Length: -1", body=POSTED), 400),
    "a hexadecimal Content-Length": (request("POST /v1/txs HTTP/1.1", "Content-Length: 0xb", body=POSTED), 400),
    "an empty Content-Length": (request("POST /v1/txs HTTP/1.1", "Content-Length:", body=POSTED), 400),
    "digits that are not ASCII": (request("POST /v1/txs HTTP/1.1", "Content-Length: ١١".encode("utf-8").decode("latin-1"), body=POSTED), 400),
    "a huge Content-Length": (request("POST /v1/txs HTTP/1.1", "Content-Length: 99999999999999999999", body=POSTED), 400),
    "no Content-Length on a POST": (request("POST /v1/txs HTTP/1.1", body=POSTED), 411),
    "chunked": (request("POST /v1/txs HTTP/1.1", "Transfer-Encoding: chunked", body=b"b\r\n" + POSTED + b"\r\n0\r\n\r\n"), 501),
    "chunked and a length": (request("POST /v1/txs HTTP/1.1", "Content-Length: 11", "Transfer-Encoding: chunked", body=POSTED), 501),
    "identity encoding": (request("POST /v1/txs HTTP/1.1", "Content-Length: 11", "Transfer-Encoding: identity", body=POSTED), 501),
    "a space before the colon": (request("POST /v1/txs HTTP/1.1", "Content-Length: 11", "Transfer-Encoding : chunked", body=POSTED), 400),
    "a folded header": (request("POST /v1/txs HTTP/1.1", "Content-Length: 11", "X-A: b\r\n Transfer-Encoding: chunked", body=POSTED), 400),
    "a bare line feed in a header": (request("GET /v1/status HTTP/1.1", "X-A: b\nTransfer-Encoding: chunked"), 400),
    "a bare carriage return in a header": (request("GET /v1/status HTTP/1.1", "X-A: b\rContent-Length: 5"), 400),
    "a zero byte in a header": (request("GET /v1/status HTTP/1.1", "X-A: b\x00c"), 400),
    "a header without a name": (request("GET /v1/status HTTP/1.1", ": b"), 400),
    "a body on a GET": (request("GET /v1/status HTTP/1.1", "Content-Length: 11", body=POSTED), 400),
    # -- the request line
    "an absolute target": (request("GET http://localhost/v1/status HTTP/1.1"), 400),
    "a target without a slash": (request("GET v1/status HTTP/1.1"), 400),
    "an asterisk": (request("GET * HTTP/1.1"), 400),
    "a fragment": (request("GET /v1/status#x HTTP/1.1"), 400),
    "HTTP/2.0": (request("GET /v1/status HTTP/2.0"), 400),
    "HTTP/0.9": (request("GET /v1/status"), 400),
    "a lower-case method": (request("get /v1/status HTTP/1.1"), 400),
    "two spaces": (request("GET  /v1/status HTTP/1.1"), 400),
    "a tab": (request("GET\t/v1/status HTTP/1.1"), 400),
    "a target that is too long": (request("GET /v1/state?key=" + "a" * 2100 + " HTTP/1.1"), 400),
    "too many headers": (request("GET /v1/status HTTP/1.1", *[f"X-{n}: 1" for n in range(70)]), 400),
    "a header block that is too large": (request("GET /v1/status HTTP/1.1", "X-A: " + "a" * 20_000), 431),
    "CONNECT": (request("CONNECT localhost:80 HTTP/1.1"), 405),
    "TRACE": (request("TRACE /v1/status HTTP/1.1"), 405),
    "PUT": (request("PUT /v1/txs HTTP/1.1", "Content-Length: 11", body=POSTED), 405),
    "DELETE": (request("DELETE /v1/txs/" + "00" * 32 + " HTTP/1.1"), 405),
    "HEAD": (request("HEAD /v1/status HTTP/1.1"), 405),
    "OPTIONS while no origin is configured": (request("OPTIONS /v1/txs HTTP/1.1", "Origin: https://evil.example", "Access-Control-Request-Method: POST"), 405),
    # -- no way out of the routes
    "dot dot": (request("GET /v1/../v1/status HTTP/1.1"), 404),
    "dot": (request("GET /v1/./status HTTP/1.1"), 404),
    "encoded dots": (request("GET /v1/%2e%2e/v1/status HTTP/1.1"), 404),
    "an encoded slash": (request("GET /v1%2fstatus HTTP/1.1"), 404),
    "two slashes in front": (request("GET //v1/status HTTP/1.1"), 404),
    "two slashes inside": (request("GET /v1//status HTTP/1.1"), 404),
    "a slash at the end": (request("GET /v1/status/ HTTP/1.1"), 404),
    "upper case": (request("GET /V1/status HTTP/1.1"), 404),
    "a backslash": (request("GET /v1\\status HTTP/1.1"), 404),
    "out of the blocks": (request("GET /v1/blocks/1/../../status HTTP/1.1"), 404),
    "a file of the machine": (request("GET /../../../../etc/passwd HTTP/1.1"), 404),
    "a hexadecimal height": (request("GET /v1/blocks/0x1 HTTP/1.1"), 400),
    "a height that is too long": (request("GET /v1/blocks/" + "9" * 40 + " HTTP/1.1"), 400),
    "a state key given twice": (request("GET /v1/state?key=a&key=b HTTP/1.1"), 400),
}


def test_one_grammar_for_every_request_and_nothing_about_this_machine_in_any_answer(tmp_path):
    async def scenario():
        async with one_node(tmp_path) as (node, chain):
            port = node.rpc_port
            await wait_for(lambda: node.height >= 1, what="a block")
            good = await raw(port, request("GET /v1/status HTTP/1.1"))
            assert good[0] == 200 and good[3].count(b"HTTP/1.1 ") == 1
            for what, (data, expected) in MALFORMED.items():
                status, headers, body, everything = await raw(port, data)
                assert status == expected, (what, status, body)
                assert everything.count(b"HTTP/1.1 ") == 1, what  # one answer, whatever followed
                assert headers["connection"] == "close" and headers["content-type"] == "application/json", what
                assert int(headers["content-length"]) == len(body), what
                assert set(json.loads(body)) == {"error"}, what
                assert not [name for name in headers if name.startswith("access-control-")], what
                for secret in (str(tmp_path), PASSWORD, node.layout.root, "Traceback", "medivote/"):
                    assert secret.encode() not in everything, (what, secret)
            assert node.failure is None and len(node.driver.mempool) == 0

    run(scenario())


def test_a_second_request_on_a_connection_is_never_read_as_a_request(tmp_path):
    """Request smuggling needs a server that goes on reading after the first request.  This one does not."""

    async def scenario():
        async with one_node(tmp_path) as (node, chain):
            port = node.rpc_port
            wanted = chain.bump("smuggled", 1)
            post = json.dumps({"tx": wanted.encode().hex()}).encode()
            smuggled = request("POST /v1/txs HTTP/1.1", f"Content-Length: {len(post)}", body=post)
            carriers = {
                "after a GET": request("GET /v1/status HTTP/1.1") + smuggled,
                "after a GET that says it has no body": request("GET /v1/status HTTP/1.1", "Content-Length: 0") + smuggled,
                "inside a body that is longer than it says": request("POST /v1/txs HTTP/1.1", "Content-Length: 2", body=b"{}" + smuggled),
                "after an OPTIONS with a body": request("OPTIONS /v1/txs HTTP/1.1", f"Content-Length: {len(smuggled)}", body=smuggled) + smuggled,
                "after a refused request": request("GET /v1/status HTTP/1.1", "Transfer-Encoding: chunked") + smuggled,
            }
            for what, data in carriers.items():
                status, headers, body, everything = await raw(port, data)
                assert everything.count(b"HTTP/1.1 ") == 1 and headers["connection"] == "close", what
                assert b"tx_id" not in everything, what
                await asyncio.sleep(0.05)
                assert wanted not in node.driver.mempool and node.driver.store.find_tx(wanted.tx_id) is None, what
            # sent on its own it is taken: the transaction was fine all along
            status, _, body, _ = await raw(port, smuggled)
            assert status == 200 and json.loads(body)["tx_id"] == wanted.tx_id.hex()

    run(scenario())


def test_no_host_name_but_this_machines_own_gets_an_answer_and_no_other_site_may_read_or_ask(tmp_path):
    async def scenario():
        async with one_node(tmp_path) as (node, chain):
            port = node.rpc_port
            for name in ("localhost", "LOCALHOST", "localhost:1", f"127.0.0.1:{port}", "[::1]", "[::1]:8080", "LocalHost:65535"):
                status, headers, body, _ = await raw(port, request("GET /v1/status HTTP/1.1", host=f"Host: {name}"))
                assert status == 200, name
            rebound = (
                "evil.example", "evil.example:80", f"evil.example:{port}", "localhost.evil.example",
                "127.0.0.1.evil.example", "localhost.", "127.0.0.2", "0.0.0.0", "127.1", "2130706433", "0x7f000001",
                "::1", "[::1", "[::1]x", "[0:0:0:0:0:0:0:1]", "localhost:", "localhost:x", "localhost:123456",
                "localhost:80:80", "localhost@evil.example", "evil.example#localhost", "localhost\tevil.example",
                "localhost evil.example", "localhost,evil.example", "", "*",
            )
            for name in rebound:
                for line in ("GET /v1/status HTTP/1.1", "GET /v1/state?key=meta/blocks HTTP/1.1", "GET /index.html HTTP/1.1"):
                    status, headers, body, everything = await raw(port, request(line, host=f"Host: {name}"))
                    assert status == 421 and json.loads(body)["error"]["code"] == "wrong_host", (name, line)
                    assert name.encode() not in everything or name == "", name  # and the name is not repeated back
                post = json.dumps({"tx": chain.bump(f"h{len(name)}", 1).encode().hex()}).encode()
                status, _, _, _ = await raw(
                    port, request("POST /v1/txs HTTP/1.1", f"Content-Length: {len(post)}", body=post, host=f"Host: {name}")
                )
                assert status == 421, name
            status, _, _, _ = await raw(port, request("GET /v1/status HTTP/1.1", "Host: evil.example"))  # two Host headers
            assert status == 400
            assert len(node.driver.mempool) == 0 and node.driver.store.find_tx(chain.bump("h0", 1).tx_id) is None
            # Another site's page can make a browser send a request here, but is shown no answer:
            # no response carries a CORS header, a preflight is refused, and nothing echoes the origin.
            origin = "Origin: https://evil.example"
            post = json.dumps({"tx": chain.bump("cors", 1).encode().hex()}).encode()
            for data in (
                request("GET /v1/status HTTP/1.1", origin),
                request("POST /v1/txs HTTP/1.1", origin, "Content-Type: text/plain", f"Content-Length: {len(post)}", body=post),
                request("OPTIONS /v1/txs HTTP/1.1", origin, "Access-Control-Request-Method: POST"),
                request("GET /v1/nothing HTTP/1.1", origin),
            ):
                _, headers, _, everything = await raw(port, data)
                assert not [name for name in headers if name.startswith("access-control-")]
                assert b"evil.example" not in everything
                assert headers["x-content-type-options"] == "nosniff" and "frame-ancestors 'none'" in headers["content-security-policy"]

    run(scenario())


def test_the_status_route_says_whether_this_validator_signs_and_the_command_line_shows_it(tmp_path, capsys):
    async def cli(*argv):
        return await asyncio.get_running_loop().run_in_executor(None, lambda: cli_run(capsys, *argv))

    async def scenario():
        chain = Chain(n=1)
        cluster = Cluster(tmp_path / "data", chain=chain, timeouts=QUICK)
        try:
            node = await cluster.start(0)
            await wait_for(lambda: node.height >= 2, what="two blocks")
            status, answer = await get_json(node.rpc_port, "/v1/status")
            # A node that signs answers with the six fields this route always had, and no other.
            assert status == 200 and "signing_blocked" not in answer
            assert set(answer) == {"chain_id", "genesis_hash", "height", "time_ms", "tip_hash", "validators_hash"}
            code, out, err = await cli("node", "status", "--url", f"http://127.0.0.1:{node.rpc_port}", "--json")
            assert code == 0 and json.loads(out)["signing_blocked"] is None and err == ""
            url = f"http://127.0.0.1:{node.rpc_port}"
            code, out, err = await cli("node", "status", "--url", url)
            assert code == 0 and "\nsigning: not blocked\n" in out and err == ""
            height = node.height
            await cluster.stop(0)

            # The same validator after a restore from a backup: the marker says that nobody has
            # said yet how far it signed.  It runs, it follows, it signs nothing, and it says so.
            layout = open_data_dir(cluster.directory(0))
            write_restore_marker(layout.root, RestoreMarker(restored_height=height))
            node = await cluster.start(0)
            assert node.is_validator and node.driver.signing_blocked is not None
            url = f"http://127.0.0.1:{node.rpc_port}"
            status, answer = await get_json(node.rpc_port, "/v1/status")
            assert status == 200 and answer["signing_blocked"] == node.driver.signing_blocked
            assert set(answer) == {
                "chain_id", "genesis_hash", "height", "signing_blocked", "time_ms", "tip_hash", "validators_hash",
            }
            assert "restored from a backup" in answer["signing_blocked"] and "allow_signing_after_restore" in answer["signing_blocked"]
            for secret in (str(tmp_path), layout.root, PASSWORD, node.public_key.hex()):
                assert secret not in answer["signing_blocked"]
            code, out, err = await cli("node", "status", "--url", url, "--json")
            assert code == 0 and json.loads(out)["signing_blocked"] == answer["signing_blocked"]
            assert "does not sign" in err and "restored from a backup" in err
            code, out, err = await cli("node", "status", "--url", url)
            assert code == 0 and "\nsigning: BLOCKED: this validator was restored from a backup" in out
            await asyncio.sleep(0.5)
            assert node.height == height and node.driver.last_signed.height <= height  # it really signs nothing
            assert node.failure is None
        finally:
            await cluster.stop_all()

    run(scenario())


def test_the_command_line_takes_an_older_nodes_status_and_refuses_a_made_up_one(tmp_path, capsys):
    old = {
        "chain_id": "old-chain", "genesis_hash": "11" * 32, "height": 5, "time_ms": 7,
        "tip_hash": "22" * 32, "validators_hash": "33" * 32,
    }
    answers = {}

    async def serve(reader, writer):
        head = await reader.readuntil(b"\r\n\r\n")
        body = json.dumps(answers[head.split(b" ")[1].decode()]).encode()
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
        await writer.drain()
        writer.close()

    async def scenario():
        server = await asyncio.start_server(serve, LOOPBACK, 0)
        port = server.sockets[0].getsockname()[1]
        loop = asyncio.get_running_loop()
        try:
            async def ask(answer, *more):
                answers["/v1/status"] = answer
                return await loop.run_in_executor(
                    None, lambda: cli_run(capsys, "node", "status", "--url", f"http://127.0.0.1:{port}", *more)
                )

            code, out, err = await ask(old, "--json")  # a node from before the field existed
            assert code == 0 and json.loads(out)["signing_blocked"] is None and json.loads(out)["height"] == 5
            code, out, err = await ask({**old, "signing_blocked": "the operator must look\x1b[2J"})
            assert code == 0 and "\x1b" not in out + err and "signing: BLOCKED: the operator must look" in out
            for bad in (7, True, "", "x" * 513, ["a"], {"a": 1}):
                code, out, err = await ask({**old, "signing_blocked": bad})
                assert code == 1 and "did not answer like a MediVote node" in err and out == "", bad
            code, out, err = await ask({**old, "signing_blocked": None, "extra": 1})
            assert code == 1 and out == ""
        finally:
            server.close()
            await server.wait_closed()

    run(scenario())


def test_a_refusal_for_want_of_room_or_budget_says_when_to_come_back(tmp_path):
    async def scenario():
        limits = Limits(tx_check_budget=2)
        async with one_node(tmp_path, limits=limits) as (node, chain):
            port = node.rpc_port
            seen = []
            for n in range(12):
                tx = Tx(chain.chain_id, "kv_set", {"key": "k", "nonce": 0, "value": n}, chain.admin.public_key, bytes([n + 1]) * 64)
                status, headers, body = await http(port, "POST", "/v1/txs", {"tx": tx.encode().hex()})
                seen.append(status)
                if status == 503:
                    assert json.loads(body)["error"]["code"] == "mempool_full"
                    assert headers["retry-after"] == "1"  # a block interval of 50 ms, in whole seconds
                else:
                    assert status == 400 and "retry-after" not in headers
            assert 503 in seen and 400 in seen
            assert node.failure is None

    run(scenario())


def test_an_rpc_error_may_carry_a_retry_after_and_a_wrong_one_is_left_out():
    assert RpcError(503, "busy", "later").retry_after is None
    assert RpcError(503, "busy", "later", 5).retry_after == 5


# ==================================================================================
# a stream of costly transactions over HTTP on a four-node network
# ==================================================================================


def expensive_install(ran, burn_s):
    """The toy handlers and a ``costly`` type that costs a whole block to check and is never valid."""

    def costly(state, ctx):
        ran.append(time.monotonic())
        time.sleep(burn_s)  # on the loop consensus runs on, as a real proof check would be
        raise ValidationError("no such ring")

    def installer(app):
        install(app)
        app.register("costly", costly, signed=False, cost=app.max_block_cost)

    return installer


async def start_with(cluster, name, installer):
    if not cluster.directory(name).exists():
        cluster.create(name, cluster.chain.keys[name])
    node = Node(cluster.directory(name), password=PASSWORD, install_handlers=installer)
    await node.start()
    cluster.nodes[name] = node
    return node


async def flood(port, chain, label, until, tally):
    n = 0
    while time.monotonic() < until:
        n += 1
        tx = unsigned_tx(chain.chain_id, "costly", {"from": label, "n": n})
        try:
            status, _, body = await http(port, "POST", "/v1/txs", {"tx": tx.encode().hex()})
        except (OSError, asyncio.TimeoutError, ValueError, IndexError):
            status = 0
        tally[status] = tally.get(status, 0) + 1


def test_a_stream_of_costly_invalid_transactions_over_http_cannot_starve_a_four_node_network(tmp_path):
    burn_s, seconds = 0.02, 3.0
    interval_s = PARAMS.block_interval_ms / 1000

    async def scenario():
        chain = Chain(n=4)
        cluster = Cluster(tmp_path / "data", chain=chain)
        ran = {name: [] for name in range(4)}
        try:
            nodes = [await start_with(cluster, name, expensive_install(ran[name], burn_s)) for name in range(4)]
            assert all(node.is_validator for node in nodes)
            await wait_for(lambda: min(node.height for node in nodes) >= 2, what="the network to commit blocks")
            before = min(node.height for node in nodes)
            started = time.monotonic()
            tally: dict[int, int] = {}
            floods = [
                asyncio.ensure_future(flood(node.rpc_port, chain, f"{name}-{k}", started + seconds, tally))
                for name, node in enumerate(nodes)
                for k in range(6)
            ]
            await asyncio.gather(*floods)
            elapsed = time.monotonic() - started
            after = min(node.height for node in nodes)
            sent = sum(tally.values())

            # Blocks kept coming, on every node, all the while.  (Measured on a quiet machine: 18 blocks
            # in these three seconds, against 3 for the same stream with the budget out of reach.)
            assert after - before >= 5, (before, after, tally)
            assert all(node.failure is None for node in nodes)
            # The network was really under the stream: far more was sent than a node may check ...
            assert tally.get(503, 0) > 2 * tally.get(400, 0) > 0, tally
            assert set(tally) <= {400, 503}, tally
            # ... and each node checked one costly transaction per block or block interval, no more:
            # the handler ran at most once between two resets of the budget.
            for name, node in enumerate(nodes):
                runs = [t for t in ran[name] if started <= t]
                assert len(runs) <= elapsed / interval_s + (node.height - before) + 2, (name, len(runs))
                assert len(runs) * 3 <= sent / 4, (name, len(runs), sent)  # a small share of what it was sent
            assert sum(len(r) for r in ran.values()) == tally.get(400, 0) + sum(1 for r in ran.values() for t in r if t < started)
            # Nothing of it is in a mempool, and the nodes still agree.
            assert all(len(node.driver.mempool) == 0 for node in nodes)
            await wait_for(lambda: min(node.height for node in nodes) >= after + 2, what="blocks after the stream")
            low = min(node.height for node in nodes)
            assert len({node.driver.store.get_block(low).hash() for node in nodes}) == 1
        finally:
            await cluster.stop_all()

    run(scenario())


def test_without_a_budget_every_one_of_them_is_checked(tmp_path):
    """The contrast: what the same stream costs a node whose operator set the budget out of reach."""

    async def scenario():
        chain = Chain(n=1)
        cluster = Cluster(tmp_path / "data", chain=chain, limits=Limits(tx_check_budget=MAX_BLOCK_COST_LIMIT))
        ran: list[float] = []
        try:
            node = await start_with(cluster, 0, expensive_install(ran, 0.0))
            for n in range(25):
                tx = unsigned_tx(chain.chain_id, "costly", {"n": n})
                status, _, _ = await http(node.rpc_port, "POST", "/v1/txs", {"tx": tx.encode().hex()})
                assert status == 400
            assert len(ran) == 25
        finally:
            await cluster.stop_all()

    run(scenario())


def test_the_budget_of_a_node_is_the_chains_block_work_limit_unless_its_configuration_says_otherwise(tmp_path):
    assert Limits().tx_check_budget == 0 and "tx_check_budget" in NodeConfig().to_obj()["limits"]
    assert NodeConfig.decode(b"{}").limits.tx_check_budget == 0  # a configuration from before the key existed
    old = NodeConfig().to_obj()
    del old["limits"]["tx_check_budget"]
    assert NodeConfig.from_obj(old) == NodeConfig()
    for bad in (-1, True, 1.5, "7", None, MAX_BLOCK_COST_LIMIT + 1):
        with pytest.raises((ValidationError, TypeError)):
            Limits(tx_check_budget=bad)

    async def scenario():
        for name, limits, expected in (("derived", Limits(), PARAMS.block_cost_limit), ("set", Limits(tx_check_budget=7), 7)):
            cluster = Cluster(tmp_path / name, chain=Chain(n=1), limits=limits)
            try:
                node = await cluster.start(0)
                assert node.driver._check_budget == expected
            finally:
                await cluster.stop_all()

    run(scenario())


# -- genesis init: the block work limit ------------------------------------------------------------------

from .test_cli_genesis_store import ADMIN as CLI_ADMIN, KEY_A as CLI_KEY_A  # noqa: E402
from .test_cli_main import fails as cli_fails, ok as cli_ok  # noqa: E402


def genesis_init(capsys, path, *extra, runner=cli_ok):
    return runner(
        capsys, "genesis", "init", "--chain-id", "cost-chain", "--validator", CLI_KEY_A, "--admin", CLI_ADMIN,
        "--out", path, "--time-ms", "1700000000000", *extra,
    )


def test_genesis_init_takes_a_block_work_limit_and_refuses_one_that_no_chain_may_have(tmp_path, capsys):
    plain, limited, largest = tmp_path / "plain.json", tmp_path / "limited.json", tmp_path / "largest.json"
    genesis_init(capsys, plain)
    genesis_init(capsys, limited, "--max-block-cost", "250")
    genesis_init(capsys, largest, "--max-block-cost", str(MAX_BLOCK_COST_LIMIT))
    without, with_limit = Genesis.load(plain), Genesis.load(limited)
    # Not asked for: the document is the one this command has always written.
    assert without.params == ChainParams() and without.params.max_block_cost is None
    assert without.params.block_cost_limit == without.params.max_txs_per_block
    # Asked for: in the document, part of what the genesis hash covers, and the limit the chain uses.
    assert with_limit.params.max_block_cost == 250 == with_limit.params.block_cost_limit
    assert with_limit.hash() != without.hash()
    assert Genesis.load(largest).params.block_cost_limit == MAX_BLOCK_COST_LIMIT
    for bad in ("0", "-1", str(MAX_BLOCK_COST_LIMIT + 1), str(2**64), "1.5", "x", "", "1e3", "0x10", "True"):
        target = tmp_path / f"bad-{len(bad)}-{abs(hash(bad))}.json"
        out, err = genesis_init(capsys, target, f"--max-block-cost={bad}", runner=lambda *a: cli_fails(*a, code=2))
        assert out == "" and not target.exists(), bad  # refused before anything is written


# -- the sign guard's table of locks: something else happens between any two instructions -----------------

DIGEST = bytes(range(32))
OTHER_DIGEST = bytes(reversed(range(32)))


def lock_is_held(path) -> bool:
    """Whether some open file holds the guard lock of ``path`` (asked through a file opened just for this)."""
    fd = os.open(os.fspath(path) + sg.LOCK_SUFFIX, os.O_RDWR)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return True
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    finally:
        os.close(fd)


def open_files() -> int:
    return len(os.listdir("/proc/self/fd")) if os.path.isdir("/proc/self/fd") else 0


def abandon(path) -> None:
    """A guard nobody closes and nobody can reach: only the garbage collector gives its lock back."""
    guard = SignGuard(path)
    guard.myself = guard  # type: ignore[attr-defined]


class Boundaries:
    """Traces the lock table's own functions instruction by instruction on the thread that enters it.

    ``run(action, intruder, at)`` runs ``action()`` and, just before the ``at``-th instruction executed
    inside those functions, runs ``intruder()`` on the same thread: what a finalizer does, at a place of
    our choosing.  It returns whether there was an ``at``-th instruction.

    When the interpreter starts to report a function's instructions differs between versions: from the
    function's second call under a tracer on some, and on Python 3.12 only once a tracer is installed
    again after a frame asked for them.  ``__enter__`` therefore runs ``warm_up`` until two runs in a row
    report the same number of instructions, installing the tracer again in between, and fails with a
    plain sentence where the interpreter never reports any.
    """

    def __init__(self, warm_up):
        self.table = {
            function.__code__
            for function in (
                sg._Table.__enter__, sg._Table.__exit__, sg._drop, sg._drop_deferred, sg._settle, sg._acquire,
                sg._release, SignGuard.close,
            )
        }
        self.at, self.seen, self.intruder, self.where = 0, 0, None, set()
        self.reported = 0  # every instruction reported, whether or not an intruder is waiting
        self.warm_up = warm_up

    def __enter__(self):
        sys.settrace(self._tracer)
        last = -1
        for _ in range(20):
            before = self.reported
            self.warm_up()
            count = self.reported - before
            if count and count == last:
                return self
            last = count
            sys.settrace(None)
            sys.settrace(self._tracer)
        sys.settrace(None)
        raise AssertionError("this interpreter does not report the lock table's instructions to a tracer")

    def __exit__(self, *exc_info):
        sys.settrace(None)

    def _inside(self, frame, event, arg):
        if event == "opcode":
            self.reported += 1
        if event == "opcode" and self.intruder is not None:
            self.seen += 1
            if self.seen == self.at:
                self.where.add(frame.f_code.co_name)
                self.intruder()  # not traced: tracing is off while a trace function runs
        return self._inside

    def _tracer(self, frame, event, arg):
        if frame.f_code in self.table:
            frame.f_trace_opcodes = True
            return self._inside
        return None

    def run(self, action, intruder, at):
        self.at, self.seen, self.intruder = at, 0, intruder
        try:
            action()
        finally:
            self.intruder = None
        return self.seen >= at


def on_a_thread(scenario, seconds=60.0):
    """A thread that is still alive afterwards is blocked on the lock table."""
    failure = []

    def target():
        try:
            scenario()
        except BaseException as exc:
            failure.append(exc)

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(seconds)
    assert not thread.is_alive(), "blocked on the guard lock table"
    if failure:
        raise failure[0]


@pytest.fixture
def collector_off():
    gc.collect()
    was = gc.isenabled()
    gc.disable()
    try:
        yield
    finally:
        if was:
            gc.enable()
        gc.collect()


def table_is_at_rest():
    assert not sg._DEFERRED and not sg._INSIDE and not sg._LOCKS_MUTEX.locked()


@pytest.mark.skipif(fcntl is None, reason="no flock on this platform")
@pytest.mark.parametrize("same_file", [False, True], ids=["another file", "the same file"])
@pytest.mark.parametrize("doing", ["open", "close"])
def test_a_finalizer_at_every_instruction_of_the_lock_table_blocks_nothing_and_leaks_nothing(
    tmp_path, collector_off, doing, same_file
):
    main, other = tmp_path / "main.guard", tmp_path / "other.guard"
    victim = main if same_file else other

    def scenario():
        def warm_up():
            SignGuard(main).close()
            SignGuard(other).close()  # both lock files exist from here on

        with Boundaries(warm_up) as boundaries:
            baseline, at = open_files(), 0
            while True:
                at += 1
                keeper = SignGuard(main) if (same_file or doing == "close") else None
                # What the collector does with a guard nobody closed is to call its finalizer; every
                # tenth time the collector itself is the intruder, otherwise the finalizer is called
                # directly (a collection costs milliseconds).
                if at % 10 == 0:
                    abandon(victim)
                    intruder, finish = gc.collect, gc.collect
                else:
                    finalize = SignGuard(victim).__del__
                    intruder = finish = finalize
                box = []
                if doing == "open":
                    reached = boundaries.run(lambda: box.append(SignGuard(main)), intruder, at)
                else:
                    reached = boundaries.run(keeper.close, intruder, at)
                finish()  # where the intruder never ran, the victim goes now
                finalize = intruder = finish = None
                table_is_at_rest()
                if doing == "open":
                    assert keeper is None or (box[0]._lock is keeper._lock and keeper._lock.refs == 2), at
                    assert box[0]._lock.refs == (2 if keeper else 1), at
                if doing == "open":
                    # The new guard holds the lock and decides; the victim's lock is gone if it was another file.
                    assert lock_is_held(main) and box[0].authorize(at, 0, PREVOTE, DIGEST), at
                    assert not box[0].authorize(at, 0, PREVOTE, OTHER_DIGEST), at
                    if keeper is not None:
                        keeper.close()
                        assert lock_is_held(main) and box[0].would_allow(at + 1, 0, PREVOTE, DIGEST), at
                    box[0].close()
                assert not lock_is_held(main) and not lock_is_held(other), at
                assert not sg._LOCKS and open_files() == baseline, (at, sg._LOCKS)  # nothing left open
                table_is_at_rest()
                if not reached:
                    break
        # Every function of the table really was interrupted, at every one of its instructions.
        wanted = {"__enter__", "__exit__", "_drop_deferred", "_settle"}
        wanted |= {"_acquire"} if doing == "open" else {"close", "_release", "_drop"}
        assert at > 100 and wanted <= boundaries.where, (at, boundaries.where)

    on_a_thread(scenario)


@pytest.mark.skipif(fcntl is None, reason="no flock on this platform")
def test_a_guard_closed_twice_at_once_gives_its_lock_back_once(tmp_path, collector_off):
    """Fixed in this review: ``close`` read the lock and cleared it in two steps, so two threads closing
    one guard both released it.  With a second guard open on the file that dropped the lock under it (a
    second process could then open the guard and sign); alone, it closed a descriptor number twice."""
    path = tmp_path / "shared.guard"

    def scenario():
        with Boundaries(lambda: SignGuard(path).close()) as boundaries:
            baseline, at = open_files(), 0
            while True:
                at += 1
                stays, closing = SignGuard(path), SignGuard(path)
                assert stays._lock is closing._lock and stays._lock.refs == 2
                reached = boundaries.run(closing.close, closing.close, at)  # the other thread, at this very point
                closing.close()
                assert stays._lock.refs == 1 and lock_is_held(path), at
                assert stays.authorize(at, 0, PREVOTE, DIGEST), at
                with pytest.raises(StorageError):
                    closing.authorize(at, 1, PREVOTE, DIGEST)
                stays.close()
                stays.close()
                assert not lock_is_held(path) and not sg._LOCKS and open_files() == baseline, at
                table_is_at_rest()
                if not reached:
                    break
        assert at > 100 and {"close", "_release", "_drop"} <= boundaries.where, (at, boundaries.where)

    on_a_thread(scenario)


@pytest.mark.skipif(fcntl is None, reason="no flock on this platform")
def test_a_reference_given_back_once_too_often_never_closes_somebody_elses_file(tmp_path):
    first = SignGuard(tmp_path / "first.guard")
    lock = first._lock
    first.close()
    assert lock.refs == 0
    second = SignGuard(tmp_path / "second.guard")  # very likely the same descriptor number again
    sg._release(lock)
    sg._release(lock)
    assert lock.refs == 0 and second._lock.refs == 1
    os.fstat(second._lock.fd)  # still open
    assert lock_is_held(tmp_path / "second.guard") and second.authorize(1, 0, PREVOTE, DIGEST)
    second.close()
    assert not lock_is_held(tmp_path / "second.guard")
    table_is_at_rest()


@pytest.mark.skipif(fcntl is None, reason="no flock on this platform")
def test_a_wait_for_the_table_that_is_interrupted_leaves_no_thread_inside_and_no_lock_behind(tmp_path, monkeypatch):
    """Fixed in this review: Ctrl-C while ``close`` waited for the table left the thread marked as inside
    it for good, so every guard that thread closed afterwards kept its file locked until the process ended."""

    class Interrupted:
        def __init__(self, real):
            self.real, self.interrupts = real, 1

        def acquire(self):
            if self.interrupts:
                self.interrupts -= 1
                raise KeyboardInterrupt
            return self.real.acquire()

        def release(self):
            return self.real.release()

        def locked(self):
            return self.real.locked()

    one, two = tmp_path / "one.guard", tmp_path / "two.guard"
    guard = SignGuard(one)
    monkeypatch.setattr(sg, "_LOCKS_MUTEX", Interrupted(sg._LOCKS_MUTEX))
    with pytest.raises(KeyboardInterrupt):
        guard.close()
    assert not sg._INSIDE and not sg._LOCKS_MUTEX.locked()
    assert guard.closed and lock_is_held(one)  # not given back yet: nothing ran after the interruption
    with pytest.raises(StorageError):
        guard.authorize(1, 0, PREVOTE, DIGEST)
    later = SignGuard(two)  # the next use of the table by anyone gives it back, once
    assert not lock_is_held(one) and lock_is_held(two)
    later.close()
    guard.close()
    assert not lock_is_held(two) and not sg._LOCKS
    table_is_at_rest()
    again = SignGuard(one)  # and the interrupted one can be opened again
    assert again.authorize(1, 0, PREVOTE, DIGEST)
    again.close()

    # The same while a guard is being opened: nothing is left locked, nothing is left inside.
    monkeypatch.setattr(sg, "_LOCKS_MUTEX", Interrupted(sg._LOCKS_MUTEX.real))
    before = open_files()
    with pytest.raises(KeyboardInterrupt):
        SignGuard(two)
    assert not sg._INSIDE and not sg._LOCKS_MUTEX.locked() and not lock_is_held(two)
    gc.collect()
    assert open_files() == before and not sg._LOCKS


@pytest.mark.skipif(fcntl is None or not hasattr(os, "fork"), reason="needs fork and flock")
def test_a_forked_child_neither_signs_with_the_guard_nor_opens_it_nor_unlocks_it_nor_blocks(tmp_path):
    import select
    import warnings

    path, elsewhere = tmp_path / "parent.guard", tmp_path / "child.guard"
    guard = SignGuard(path)
    assert guard.authorize(5, 0, PREVOTE, DIGEST)
    abandoned = SignGuard(tmp_path / "queued.guard")
    # The worst moment to fork: another thread holds the table, a thread is marked inside, a release is queued.
    sg._LOCKS_MUTEX.acquire()
    sg._INSIDE.add(-1)
    sg._DEFERRED.append(abandoned._lock)
    read_end, write_end = os.pipe()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            pid = os.fork()
        if pid == 0:  # the child: report and leave without running anything of pytest's
            said = []
            try:
                os.close(read_end)
                for attempt in (
                    lambda: guard.authorize(6, 0, PREVOTE, DIGEST),
                    lambda: guard.would_allow(6, 0, PREVOTE, DIGEST),
                    lambda: guard.raise_to(6, 0, PREVOTE, DIGEST),
                    lambda: SignGuard(path),
                ):
                    try:
                        said.append("allowed" if attempt() else "no")
                    except StorageError:
                        said.append("refused")
                own = SignGuard(elsewhere)  # the table works in the child: nothing of the parent's blocks it
                said.append("own" if own.authorize(1, 0, PREVOTE, DIGEST) else "own refused")
                own.close()
                guard.close()  # the child's copy; the parent's lock must survive this
                said.append("rest" if not sg._DEFERRED and not sg._INSIDE and not sg._LOCKS_MUTEX.locked() else "dirty")
                os.write(write_end, ",".join(said).encode())
            finally:
                os._exit(0)
        os.close(write_end)
        write_end = -1
        ready, _, _ = select.select([read_end], [], [], 30)
        if not ready:
            os.kill(pid, 9)
        report = os.read(read_end, 4096) if ready else b"the child blocked"
        os.waitpid(pid, 0)
    finally:
        sg._DEFERRED.clear()
        sg._INSIDE.discard(-1)
        sg._LOCKS_MUTEX.release()
        os.close(read_end)
        if write_end != -1:
            os.close(write_end)
    assert report == b"refused,no,refused,refused,own,rest"
    # The parent still holds its lock and still decides against its own record.
    assert lock_is_held(path) and guard.last.height == 5
    assert guard.authorize(6, 0, PREVOTE, DIGEST) and not guard.authorize(6, 0, PREVOTE, OTHER_DIGEST)
    guard.close()
    abandoned.close()
    assert not lock_is_held(path)
    table_is_at_rest()


# -- never sign twice: the guard file has it before the signature exists ---------------------------------

from medivote.chain.commit import SIG_TAG_VOTE  # noqa: E402
from medivote.chain.consensus.core import sign_digest  # noqa: E402
from medivote.chain.consensus.messages import PROPOSE, SIG_TAG_PROPOSAL, sign_vote  # noqa: E402
from medivote.crypto.sigs import SigningKey  # noqa: E402

from .test_chain_driver import content_of, log_files, slot_of  # noqa: E402


def test_every_signature_is_in_the_guard_file_before_it_exists_whatever_happens_to_the_log_and_the_clock(
    bench, monkeypatch
):
    toy = Toy()
    chain = reference_chain(toy, 3)
    me = proposer_key(toy, 4)
    others = [k for k in toy.keys if k is not me]
    guard_dir = bench.root / "node" / "guard"
    made, early = [], []
    real_sign = SigningKey.sign

    def record_file():
        [path] = [
            p for p in guard_dir.iterdir() if p.name.startswith("signguard-") and not p.name.endswith(sg.LOCK_SUFFIX)
        ]
        return path

    def watched(self, tag, message):
        if self.public_key == me.public_key and tag in (SIG_TAG_VOTE, SIG_TAG_PROPOSAL):
            digest = sign_digest(tag, message)
            record = SignGuard._load(str(record_file()))  # what is on the disk at this very moment
            if record is None or record.digest != digest:
                early.append((tag, digest.hex()))
            else:
                made.append(((record.height, record.round, record.step), digest))
        return real_sign(self, tag, message)

    monkeypatch.setattr(SigningKey, "sign", watched)
    signed = {}

    def note(messages):
        for message in messages:
            signed.setdefault(slot_of(message), set()).add(content_of(message))
        return [slot_of(m)[1:] for m in messages]

    def opened():
        driver = bench.driver(toy, key=me)
        for block, commit in chain:
            if driver.height < block.header.height:
                driver.on_block(block, commit)
        assert driver.height == 3
        return driver

    def stop(driver):
        bench.close(driver)
        driver.close()

    def others_prevote(driver, value_id, round_=0):
        sent = []
        for key in others:
            sent += broadcasts(driver.on_message(sign_vote(key, toy.chain_id, PREVOTE, 4, round_, value_id)))
        return sent

    # 1. The three kinds of signature, in round 0 of height 4: each was on the disk first.
    driver = opened()
    sent = broadcasts(driver.start())
    value_id = sent[0].value and driver.core.value_id(sent[0].value) if hasattr(driver.core, "value_id") else None
    if value_id is None:
        from medivote.chain.block import Block

        value_id = Block.decode(sent[0].value, len(sent[0].value)).hash()
    sent += others_prevote(driver, value_id)
    assert note(sent) == [("proposal", 4, 0), (PREVOTE, 4, 0), (PRECOMMIT, 4, 0)]
    assert [slot for slot, _ in made] == [(4, 0, PROPOSE), (4, 0, PREVOTE), (4, 0, PRECOMMIT)] and early == []
    stop(driver)

    # 2. The end of the log is torn off and the clock is an hour ahead: the others now prevote nil in
    #    round 0, which asks this validator for a second, different precommit there.
    log = log_files(bench.root)[-1]  # the log of height 4
    assert log.name.endswith("-000000000004.log")
    whole = log.read_bytes()
    log.write_bytes(whole[:-9])
    bench.clock.now += 3_600_000
    driver = opened()
    assert driver.last_signed.step == PRECOMMIT and driver.last_signed.height == 4
    again = broadcasts(driver.start()) + others_prevote(driver, None)
    note(again)
    stop(driver)

    # 3. The log of the height is gone altogether and the clock is two hours back.
    for path in log_files(bench.root):
        path.unlink()
    bench.clock.now -= 7_200_000
    driver = opened()
    assert driver.last_signed.step == PRECOMMIT  # the guard still knows
    again = broadcasts(driver.start()) + others_prevote(driver, None)
    note(again)
    assert all(slot[1:] != (PRECOMMIT, 4, 0) or content == value_id for slot in signed for content in signed[slot])
    stop(driver)

    # 4. A log whose middle was changed is not believed: the validator does not start on it.
    log.write_bytes(whole[:40] + bytes([whole[40] ^ 1]) + whole[41:])
    with pytest.raises(StorageError):
        opened()
    for store in bench.stores:
        store.close()
    log.write_bytes(whole)

    # 5. The guard record is gone while its lock file says it has signed: nothing is signed, nothing starts.
    record = record_file()
    kept = record.read_bytes()
    record.unlink()
    with pytest.raises(StorageError, match="sign guard"):
        opened()
    for store in bench.stores:
        store.close()
    record.write_bytes(kept)
    os.chmod(record, 0o600)

    # 6. Back in order, in a later round: new slots only, each on the disk first.
    driver = opened()
    note(broadcasts(driver.start()))
    stop(driver)

    assert early == []
    assert all(len(contents) == 1 for contents in signed.values()), signed
    digests = {}
    for slot, digest in made:
        digests.setdefault(slot, set()).add(digest)
    assert all(len(found) == 1 for found in digests.values()) and len(digests) >= 3


# -- start-up: one process per data directory, private files, no links -----------------------------------

import shutil  # noqa: E402
import stat  # noqa: E402


def test_a_second_node_on_a_data_directory_is_refused_and_what_protects_the_key_is_private_and_is_no_link(tmp_path):
    async def scenario():
        directory = tmp_path / "data" / "node-0"
        async with one_node(tmp_path) as (node, chain):
            await wait_for(lambda: node.height >= 2, what="two blocks")
            # A second node over the same directory, while the first runs: refused, and the first goes on.
            with pytest.raises(StorageError):
                second = Node(directory, password=PASSWORD, install_handlers=install)
                await second.start()
            height = node.height
            await wait_for(lambda: node.height >= height + 2, what="the first node still decides")
            # Private: nobody else gets into the directory or any directory in it, the key and everything
            # that keeps it from signing twice are the owner's alone, and nothing is reached through a link.
            assert stat.S_IMODE(os.lstat(directory).st_mode) == 0o700
            for root, dirs, files in os.walk(directory):
                for name in dirs + files:
                    info = os.lstat(os.path.join(root, name))
                    assert not stat.S_ISLNK(info.st_mode), name
                    private = name in dirs or os.path.basename(root) in ("guard", "keys")
                    assert stat.S_IMODE(info.st_mode) == (0o700 if name in dirs else 0o600) or not private, name
            guard_files = sorted(os.listdir(directory / "guard"))
            assert any(n.startswith("signguard-") and n.endswith(sg.LOCK_SUFFIX) for n in guard_files), guard_files
            assert any(n.startswith("wal-") for n in guard_files), guard_files
        return directory

    directory = run(scenario())

    async def start_again():
        node = Node(directory, password=PASSWORD, install_handlers=install)
        try:
            await node.start()
            return node.height
        finally:
            await node.stop()

    # Stopped.  A link where the guard record, its lock or the log should be is never followed.
    aside = tmp_path / "aside"
    aside.mkdir()
    names = sorted(n for n in os.listdir(directory / "guard") if n.startswith(("signguard-", "wal-")))
    newest_log = [n for n in names if n.startswith("wal-")][-1]
    refused = []
    for name in names:
        original, moved = directory / "guard" / name, aside / name
        shutil.move(original, moved)
        before = moved.read_bytes()
        os.symlink(moved, original)
        try:
            run(start_again())
        except StorageError:
            refused.append(name)
            os.unlink(original)
        else:
            # Only the log of a height that is decided already: thrown away as such a log always is, unread.
            assert name.startswith("wal-") and not os.path.lexists(original), name
        assert moved.read_bytes() == before, name  # nothing was written (or read and repaired) through the link
        if name in refused:
            shutil.move(moved, original)
    # The guard record and its lock file each stop the node; of the logs only the one of the height at
    # work can (``test_consensus_wal.py`` shows that a log is never opened through a link).
    guards = [n for n in names if n.startswith("signguard-")]
    assert len(guards) == 2 and set(guards) <= set(refused) <= set(guards) | {newest_log}, (names, refused)
    assert run(start_again()) >= 2  # and with the files back it starts


# -- the command line and the server say what an open API means ------------------------------------------

from medivote.node.layout import DataDir  # noqa: E402
from medivote.node.rpc import RpcServer  # noqa: E402

from .test_cli_main import prompts  # noqa: E402,F401  (a fixture)
from .test_cli_node import site  # noqa: E402,F401  (a fixture)


def test_node_run_says_what_the_configuration_opens_up_before_it_asks_for_the_password(capsys, site, prompts):
    site.init(capsys)
    layout = DataDir(str(site.data))
    cases = [
        (NodeConfig(), []),
        (NodeConfig(rpc_allowed_hosts=("vote.example.org",)), []),
        (NodeConfig(rpc_host="0.0.0.0"), ["no TLS and no authentication", "rpc.allowed_hosts is not set"]),
        (NodeConfig(rpc_host="0.0.0.0", rpc_allowed_hosts=("vote.example.org",)), ["no TLS and no authentication"]),
        (NodeConfig(rpc_cors_origin="*"), ['rpc.cors_origin is "*"']),
        (NodeConfig(rpc_allowed_hosts=("*",)), ['rpc.allowed_hosts is ["*"]']),
        (
            NodeConfig(rpc_host="0.0.0.0", rpc_cors_origin="*", rpc_allowed_hosts=("*",)),
            ["no TLS and no authentication", 'rpc.cors_origin is "*"', 'rpc.allowed_hosts is ["*"]'],
        ),
    ]
    for config, expected in cases:
        layout.save_config(config)
        prompts.asked.clear()
        prompts.will_answer(KeyboardInterrupt())  # as far as the password prompt, and no further
        code, out, err = cli_run(capsys, "node", "run", site.data, "--rpc-not-loopback")
        warnings = [line for line in err.splitlines() if line.startswith("medivote: warning: ")]
        assert code == 1 and out == "" and len(prompts.asked) == 1, (config, err)
        assert len(warnings) == len(expected), (config, err)
        for line, words in zip(warnings, expected):
            assert words in line and line.isprintable(), (config, err)


def test_the_server_itself_warns_whoever_embeds_it_when_it_does_not_listen_on_loopback(tmp_path, caplog, monkeypatch):
    class NotBound(Exception):
        pass

    async def scenario():
        async with one_node(tmp_path) as (node, chain):
            async def refuse(*args, **kwargs):
                raise NotBound  # this test opens no socket outside 127.0.0.1

            monkeypatch.setattr(asyncio, "start_server", refuse)
            caplog.clear()
            with caplog.at_level("WARNING", logger="medivote"):
                for host, hosts, says in (
                    ("127.0.0.1", None, None),
                    ("localhost", None, None),
                    ("::1", None, None),
                    ("0.0.0.0", None, "answers under any Host name"),
                    ("0.0.0.0", ("vote.example.org",), "no TLS and no authentication"),
                    ("192.0.2.7", None, "192.0.2.7"),
                ):
                    before = len(caplog.records)
                    server = RpcServer(driver=node.driver, host=host, port=0, allowed_hosts=hosts)
                    with pytest.raises(NotBound):
                        await server.start()
                    new = [r.getMessage() for r in caplog.records[before:]]
                    if says is None:
                        assert new == [], (host, new)
                    else:
                        assert len(new) == 1 and says in new[0] and "not on loopback" in new[0], (host, new)
                        assert ("any Host name" in new[0]) == (hosts is None)
            monkeypatch.undo()

    run(scenario())


def test_posting_a_queued_transaction_again_offers_it_to_the_peers_again(tmp_path):
    """Gossip offers a transaction once.  A peer that had no budget or no room for it then does not have
    it, and gets it when the sender posts it again: to the node that holds it, at no cost to the budget."""

    async def scenario():
        async with one_node(tmp_path, n=4, limits=Limits(tx_check_budget=1)) as (node, chain):  # no quorum: no blocks
            offered = []
            real = node.p2p.broadcast_tx
            node.p2p.broadcast_tx = lambda tx: (offered.append(tx.tx_id), real(tx))[1]
            tx = chain.bump("a", 1)
            payload = {"tx": tx.encode().hex()}
            for _ in range(3):
                status, _, body = await http(node.rpc_port, "POST", "/v1/txs", payload)
                assert status == 200 and json.loads(body)["tx_id"] == tx.tx_id.hex()
            assert offered == [tx.tx_id] * 3 and len(node.driver.mempool) == 1
            # The budget (one unit here) is spent by the first of them only: another transaction is still
            # refused for the rest of the interval, and that one is not offered to anybody.
            status, headers, _ = await http(node.rpc_port, "POST", "/v1/txs", {"tx": chain.bump("b", 1).encode().hex()})
            assert status in (200, 503)  # 200 only if a block interval of the clock ended in between
            assert len(offered) == (4 if status == 200 else 3)

    run(scenario())
