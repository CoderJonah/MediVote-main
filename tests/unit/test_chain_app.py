"""ChainApp: transaction and block execution, on a toy application.

The toy application (``Toy``) is also what the driver tests run their chains
on.  It has a signed ``kv_set`` that only a genesis administrator may send
(with a nonce per signer against replays), an unsigned ``counter_bump`` that
is its own replay protection (a counter only accepts its next value), and an
end-of-block hook that writes to the state in every block.
"""
import dataclasses
import hashlib

import pytest

from medivote.chain.app import BlockContext, ChainApp, TxContext
from medivote.chain.block import Block, check_block, commit_hash, compute_tx_root
from medivote.chain.commit import PRECOMMIT, SIG_TAG_VOTE, Commit, CommitSig, vote_sign_bytes
from medivote.chain.genesis import ChainParams, Genesis
from medivote.chain.state import ReadOnlyState, State
from medivote.chain.tx import Tx, signed_tx, unsigned_tx
from medivote.chain.validators import Validator, ValidatorSet
from medivote.crypto.merkle import merkle_root
from medivote.crypto.sigs import SigningKey
from medivote.codec import canonical_bytes
from medivote.errors import ChainError, CryptoError, ValidationError

CHAIN = "toy-chain"
GENESIS_TIME = 1_800_000_000_000
SMALL = ChainParams(max_tx_bytes=1024, max_block_bytes=1024 + 65_536, max_txs_per_block=100, block_interval_ms=100)


def toy_key(label):
    """The same key for the same label in every run, so that runs can be compared."""
    return SigningKey(hashlib.sha256(b"medivote-toy:" + label.encode()).digest())


# -- the toy application -------------------------------------------------------


def kv_set(state, ctx):
    tx, payload = ctx.tx, ctx.tx.payload
    if tx.signer not in ctx.genesis.admins:
        raise ValidationError("only an administrator may set keys")
    if set(payload) != {"key", "nonce", "value"} or not isinstance(payload["key"], str):
        raise ValidationError("malformed kv_set")
    nonce_key = "nonce/" + tx.signer.hex()
    if payload["nonce"] != (state.get(nonce_key) or 0):
        raise ValidationError("wrong nonce")
    state.set(nonce_key, payload["nonce"] + 1)
    if payload["value"] is None:
        state.delete("kv/" + payload["key"])
    else:
        state.set("kv/" + payload["key"], payload["value"])


def counter_bump(state, ctx):
    payload = ctx.tx.payload
    if set(payload) != {"counter", "n"} or not isinstance(payload["counter"], str):
        raise ValidationError("malformed counter_bump")
    key = "counter/" + payload["counter"]
    if payload["n"] != (state.get(key) or 0) + 1:
        raise ValidationError("not the next value of this counter")
    state.set(key, payload["n"])


def end_block(state, ctx):
    state.set("meta/blocks", (state.get("meta/blocks") or 0) + 1)
    state.set("meta/last", {"height": ctx.height, "proposer": ctx.proposer.hex(), "time_ms": ctx.time_ms})


def toy_app(genesis, **kwargs):
    app = ChainApp(genesis, **kwargs)
    app.register("kv_set", kv_set, signed=True)
    app.register("counter_bump", counter_bump, signed=False)
    app.on_end_block(end_block)
    return app


class Toy:
    """Deterministic validators and administrators, a genesis document and transaction builders."""

    def __init__(self, n=4, params=None, powers=None, chain_id=CHAIN):
        self.chain_id = chain_id
        self.keys = sorted((toy_key(f"validator-{i}") for i in range(n)), key=lambda k: k.public_key)
        self.admin = toy_key("admin")
        self.admin2 = toy_key("admin-2")
        self.stranger = toy_key("stranger")
        powers = powers or [1] * n
        self.validators = ValidatorSet([Validator(k.public_key, powers[i], f"v{i}") for i, k in enumerate(self.keys)])
        self.genesis = Genesis(
            chain_id, GENESIS_TIME, self.validators, (self.admin.public_key, self.admin2.public_key), params or SMALL
        )

    def app(self, **kwargs):
        return toy_app(self.genesis, **kwargs)

    def kv(self, key, value, nonce, signer=None, chain_id=None):
        return signed_tx(chain_id or self.chain_id, "kv_set", {"key": key, "nonce": nonce, "value": value}, signer or self.admin)

    def bump(self, counter, n, chain_id=None):
        return unsigned_tx(chain_id or self.chain_id, "counter_bump", {"counter": counter, "n": n})

    def commit_for(self, block, round_=0, signers=None):
        message = vote_sign_bytes(self.chain_id, block.header.height, round_, PRECOMMIT, block.hash())
        chosen = sorted(self.keys if signers is None else signers, key=lambda k: k.public_key)
        return Commit(
            block.header.height, round_, block.hash(),
            tuple(CommitSig(k.public_key, k.sign(SIG_TAG_VOTE, message)) for k in chosen),
        )

    def build(self, app, txs=(), prev=None, time_ms=None, rejected=None, **overrides):
        """The next block for ``app`` from ``txs``; ``prev`` is the ``(block, commit)`` it extends."""
        height = app.height + 1
        fields = dict(
            height=height,
            time_ms=app.last_time_ms + 2000 if time_ms is None else time_ms,
            prev_hash=self.genesis.hash() if prev is None else prev[0].hash(),
            proposer=self.validators.proposer(height, 0),
            last_commit=None if prev is None else prev[1],
            candidates=list(txs),
            rejected=rejected,
        )
        fields.update(overrides)
        return app.build_block(**fields)

    def extend(self, app, txs=(), prev=None, **kwargs):
        """Build, apply and commit one block: ``(block, commit)``."""
        block = self.build(app, txs, prev, **kwargs)
        app.apply_block(block)
        return block, self.commit_for(block)

    def chain(self, app, blocks):
        """Apply one block per entry of ``blocks`` (each a list of transactions): ``[(block, commit), ...]``."""
        out, prev = [], None
        for txs in blocks:
            prev = self.extend(app, txs, prev)
            out.append(prev)
        return out


def rebody(block, txs, **header_changes):
    """The block with other transactions and a header recomputed to match them (``state_root`` is kept)."""
    txs = tuple(txs)
    header = dataclasses.replace(block.header, tx_root=compute_tx_root(txs), **header_changes)
    return Block(header, txs, block.last_commit)


def reheader(block, **header_changes):
    return Block(dataclasses.replace(block.header, **header_changes), block.txs, block.last_commit)


def expected_root(pairs):
    return merkle_root([canonical_bytes([key, pairs[key]]) for key in sorted(pairs)])


@pytest.fixture(scope="module")
def toy():
    return Toy()


@pytest.fixture
def app(toy):
    return toy.app()


def snapshot_of(app):
    return (app.height, app.last_time_ms, app.state_root, app.last_block_hash, dict(app.state.iter_prefix("")))


# -- construction and registration -----------------------------------------------


def test_new_app_starts_empty_at_height_zero(toy, app):
    assert app.height == 0 and app.last_time_ms == GENESIS_TIME and app.genesis is toy.genesis
    assert app.last_block_hash == toy.genesis.hash()
    assert app.state_root == State().root() and len(app.state) == 0
    assert app.tx_types == ("counter_bump", "kv_set")


def test_constructor_rejects_inconsistent_arguments(toy):
    state = State()
    with pytest.raises(ChainError):
        ChainApp("genesis")
    for bad in (-1, True, 1.0, "1"):
        with pytest.raises(ChainError):
            ChainApp(toy.genesis, State(), bad, GENESIS_TIME + 1)
    with pytest.raises(ChainError):
        ChainApp(toy.genesis, height=0, last_time_ms=GENESIS_TIME + 5)
    with pytest.raises(ChainError):
        ChainApp(toy.genesis, height=0, last_block_hash=bytes(32))
    with pytest.raises(ChainError):
        ChainApp(toy.genesis, height=3, last_time_ms=GENESIS_TIME + 5)  # no state
    with pytest.raises(ChainError):
        ChainApp(toy.genesis, state, height=3)  # no time
    with pytest.raises(ChainError):
        ChainApp(toy.genesis, state, height=3, last_time_ms=GENESIS_TIME)  # not after genesis
    with pytest.raises(ChainError):
        ChainApp(toy.genesis, state.fork())  # a fork cannot be the committed state
    with pytest.raises(ChainError):
        ChainApp(toy.genesis, {"a": 1})
    with pytest.raises(ChainError):
        ChainApp(toy.genesis, state, height=3, last_time_ms=GENESIS_TIME + 5, last_block_hash=b"short")
    ok = ChainApp(toy.genesis, state, height=3, last_time_ms=GENESIS_TIME + 5)
    assert (ok.height, ok.last_time_ms, ok.last_block_hash) == (3, GENESIS_TIME + 5, None)
    ok2 = ChainApp(toy.genesis, State(), height=0, last_time_ms=GENESIS_TIME, last_block_hash=toy.genesis.hash())
    assert ok2.height == 0


def test_register_is_strict(toy):
    app = ChainApp(toy.genesis)
    for bad in ("", "Upper", "1abc", "has space", "x" * 33, 7, None):
        with pytest.raises(ValidationError):
            app.register(bad, kv_set, signed=True)
    with pytest.raises(ValidationError):
        app.register("kv_set", "not callable", signed=True)
    for bad in (1, 0, None, "yes"):
        with pytest.raises(ValidationError):
            app.register("kv_set", kv_set, signed=bad)
    app.register("kv_set", kv_set, signed=True)
    with pytest.raises(ValidationError):
        app.register("kv_set", counter_bump, signed=False)  # a type has one handler
    with pytest.raises(ValidationError):
        app.on_end_block(None)
    assert app.tx_types == ("kv_set",)


# -- check_tx ------------------------------------------------------------------------


def test_check_tx_accepts_valid_transactions_and_changes_nothing(toy, app):
    before = snapshot_of(app)
    app.check_tx(toy.kv("colour", "blue", 0))
    app.check_tx(toy.kv("colour", {"deep": [1, 2, {"x": None}]}, 0, signer=toy.admin2))
    app.check_tx(toy.bump("a", 1))
    assert snapshot_of(app) == before  # not even a valid transaction leaves a trace


def test_check_tx_rejects_unknown_type(toy, app):
    with pytest.raises(ValidationError, match="unknown transaction type"):
        app.check_tx(unsigned_tx(CHAIN, "mystery", {}))
    with pytest.raises(ValidationError, match="unknown transaction type"):
        app.check_tx(signed_tx(CHAIN, "mystery", {}, toy.admin))


def test_check_tx_requires_a_signature_where_the_type_is_signed(toy, app):
    payload = {"key": "colour", "nonce": 0, "value": "blue"}
    with pytest.raises(ValidationError, match="must be signed"):
        app.check_tx(unsigned_tx(CHAIN, "kv_set", payload))
    good = toy.kv("colour", "blue", 0)
    forged = Tx(CHAIN, "kv_set", good.payload, signer=toy.admin.public_key, signature=bytes(64))
    with pytest.raises(ValidationError, match="signature is invalid"):
        app.check_tx(forged)
    # a signature by the administrator over other content does not carry over
    moved = Tx(CHAIN, "kv_set", {"key": "colour", "nonce": 0, "value": "red"}, signer=good.signer, signature=good.signature)
    with pytest.raises(ValidationError, match="signature is invalid"):
        app.check_tx(moved)
    # nor does a valid signature by somebody the handler does not accept
    with pytest.raises(ValidationError, match="administrator"):
        app.check_tx(toy.kv("colour", "blue", 0, signer=toy.stranger))


def test_check_tx_refuses_a_signature_where_the_type_is_unsigned(toy, app):
    with pytest.raises(ValidationError, match="must not be signed"):
        app.check_tx(signed_tx(CHAIN, "counter_bump", {"counter": "a", "n": 1}, toy.admin))
    app.check_tx(toy.bump("a", 1))


def test_check_tx_rejects_wrong_chain(toy, app):
    with pytest.raises(ValidationError, match="chain"):
        app.check_tx(toy.kv("colour", "blue", 0, chain_id="other-chain"))
    with pytest.raises(ValidationError, match="chain"):
        app.check_tx(toy.bump("a", 1, chain_id="other-chain"))


def test_check_tx_rejects_oversized_transactions(toy, app):
    limit = toy.genesis.params.max_tx_bytes
    fits = toy.kv("k", "x" * 700, 0)
    assert len(fits.encode()) <= limit
    app.check_tx(fits)
    big = toy.kv("k", "x" * 1100, 0)
    assert len(big.encode()) > limit
    with pytest.raises(ValidationError, match="max_tx_bytes"):
        app.check_tx(big)
    with pytest.raises(ValidationError, match="max_tx_bytes"):
        app.check_tx(unsigned_tx(CHAIN, "counter_bump", {"counter": "a" * 1100, "n": 1}))


def test_check_tx_rejects_things_that_are_not_transactions(toy, app):
    for junk in (None, b"bytes", {"type": "kv_set"}, toy.kv("a", 1, 0).to_obj()):
        with pytest.raises(ValidationError, match="not a transaction"):
            app.check_tx(junk)


def test_check_tx_applies_the_handlers_rules_against_committed_state(toy, app):
    with pytest.raises(ValidationError, match="wrong nonce"):
        app.check_tx(toy.kv("colour", "blue", 1))
    with pytest.raises(ValidationError, match="next value"):
        app.check_tx(toy.bump("a", 2))
    with pytest.raises(ValidationError, match="malformed"):
        app.check_tx(unsigned_tx(CHAIN, "counter_bump", {"counter": "a"}))
    toy.extend(app, [toy.kv("colour", "blue", 0), toy.bump("a", 1)])
    # what was valid before the block is a replay after it, and the successors are valid now
    with pytest.raises(ValidationError, match="wrong nonce"):
        app.check_tx(toy.kv("colour", "blue", 0))
    with pytest.raises(ValidationError, match="next value"):
        app.check_tx(toy.bump("a", 1))
    app.check_tx(toy.kv("colour", "red", 1))
    app.check_tx(toy.bump("a", 2))


def test_check_tx_context(toy):
    seen = []
    app = toy.app()
    app.register("probe", lambda state, ctx: seen.append(ctx), signed=False)
    tx = unsigned_tx(CHAIN, "probe", {})
    app.check_tx(tx)
    app.check_tx(tx, time_ms=GENESIS_TIME + 777)
    toy.extend(app, [], time_ms=GENESIS_TIME + 5000)
    app.check_tx(tx)
    assert [(c.height, c.time_ms, c.position) for c in seen] == [
        (1, GENESIS_TIME + 1, 0), (1, GENESIS_TIME + 777, 0), (2, GENESIS_TIME + 5001, 0),
    ]
    assert all(isinstance(c, TxContext) and c.genesis is toy.genesis and c.tx is tx for c in seen)
    for bad in (-1, True, 1.5, "soon"):
        with pytest.raises(ValidationError):
            app.check_tx(tx, time_ms=bad)


# -- a failing transaction leaves no trace ----------------------------------------------


def writes_then(exception):
    def handler(state, ctx):
        state.set("junk/written", ctx.tx.payload)
        state.delete("kv/colour")
        raise exception

    return handler


@pytest.mark.parametrize(
    "exception",
    [ValidationError("no"), CryptoError("bad proof"), ChainError("no"), ZeroDivisionError("bug"), KeyError("bug"),
     RecursionError("deep"), MemoryError()],
)
def test_a_failing_handler_makes_the_transaction_invalid_and_leaves_no_trace(toy, exception):
    app = toy.app()
    app.register("half_done", writes_then(exception), signed=False)
    toy.extend(app, [toy.kv("colour", "blue", 0)])
    before = snapshot_of(app)
    bad = unsigned_tx(CHAIN, "half_done", {"x": 1})
    with pytest.raises(ValidationError):
        app.check_tx(bad)
    assert snapshot_of(app) == before


def test_failing_transactions_are_skipped_when_building(toy):
    app = toy.app()
    app.register("half_done", writes_then(ZeroDivisionError("bug")), signed=False)
    first = toy.extend(app, [toy.kv("colour", "blue", 0)])
    bad = unsigned_tx(CHAIN, "half_done", {"x": 1})
    rejected = []
    block = toy.build(app, [toy.bump("a", 1), bad, toy.bump("a", 2)], first, rejected=rejected)
    assert [tx.type for tx in block.txs] == ["counter_bump", "counter_bump"] and rejected == [bad]
    app.apply_block(block)
    state = dict(app.state.iter_prefix(""))
    assert state["counter/a"] == 2 and state["kv/colour"] == "blue" and "junk/written" not in state


def test_keyboard_interrupt_and_system_exit_are_never_swallowed(toy):
    for exception in (KeyboardInterrupt, SystemExit):
        app = toy.app()

        def handler(state, ctx, exception=exception):
            raise exception()

        app.register("stop", handler, signed=False)
        tx = unsigned_tx(CHAIN, "stop", {})
        with pytest.raises(exception):
            app.check_tx(tx)
        with pytest.raises(exception):
            toy.build(app, [tx])
        hooked = toy.app()
        hooked.on_end_block(handler)
        with pytest.raises(exception):
            toy.build(hooked, [])


# -- build_block ---------------------------------------------------------------------------


def test_build_block_executes_in_order_and_fills_in_the_roots(toy, app):
    txs = [toy.kv("a", 1, 0), toy.bump("c", 1), toy.kv("b", [2], 1), toy.bump("c", 2), toy.kv("a", None, 2)]
    rejected = []
    block = toy.build(app, txs, rejected=rejected)
    assert list(block.txs) == txs and rejected == []
    assert app.height == 0 and app.state_root == State().root()  # building commits nothing
    header = block.header
    assert (header.height, header.time_ms, header.prev_hash) == (1, GENESIS_TIME + 2000, toy.genesis.hash())
    assert header.proposer == toy.validators.proposer(1, 0) and block.last_commit is None
    assert header.tx_root == compute_tx_root(txs) and header.validators_hash == toy.genesis.validators_hash
    admin = toy.admin.public_key.hex()
    assert header.state_root == expected_root({
        "kv/b": [2], "counter/c": 2, f"nonce/{admin}": 3, "meta/blocks": 1,
        "meta/last": {"height": 1, "proposer": header.proposer.hex(), "time_ms": header.time_ms},
    })
    check_block(block, genesis=toy.genesis, prev_hash=toy.genesis.hash(), prev_time_ms=GENESIS_TIME)
    app.apply_block(block)
    assert app.state_root == header.state_root and app.height == 1


def test_build_block_skips_invalid_candidates_and_reports_them(toy, app):
    good = [toy.kv("a", 1, 0), toy.bump("c", 1), toy.kv("b", 2, 1)]
    bad = [
        toy.kv("a", 1, 5),  # wrong nonce
        toy.kv("a", 1, 0, signer=toy.stranger),  # not an administrator
        toy.bump("c", 7),  # not the next value
        unsigned_tx(CHAIN, "mystery", {}),  # unknown type
        unsigned_tx(CHAIN, "kv_set", {"key": "a", "nonce": 0, "value": 1}),  # unsigned
        signed_tx(CHAIN, "counter_bump", {"counter": "c", "n": 1}, toy.admin),  # signed
        toy.bump("c", 1, chain_id="other-chain"),  # another chain
        toy.kv("big", "x" * 1100, 0),  # oversized
        Tx(CHAIN, "kv_set", {"key": "a", "nonce": 0, "value": 1}, signer=toy.admin.public_key, signature=bytes(64)),
    ]
    candidates = [bad[0], good[0], bad[1], bad[2], good[1], bad[3], bad[4], bad[5], good[2], bad[6], bad[7], bad[8]]
    rejected = []
    block = toy.build(app, candidates, rejected=rejected)
    assert list(block.txs) == good
    assert rejected == bad
    app.validate_block(block, prev_hash=toy.genesis.hash())
    # without a list to report to, the result is the same
    assert toy.build(toy.app(), candidates) == block


def test_build_block_a_candidate_can_depend_on_an_earlier_one_but_not_a_later_one(toy, app):
    rejected = []
    block = toy.build(app, [toy.kv("a", 1, 1), toy.kv("a", 2, 0), toy.bump("c", 2), toy.bump("c", 1)], rejected=rejected)
    assert [tx.payload["nonce"] if tx.type == "kv_set" else tx.payload["n"] for tx in block.txs] == [0, 1]
    assert len(rejected) == 2


def test_build_block_ignores_duplicates_and_non_transactions(toy, app):
    tx = toy.bump("c", 1)
    rejected = []
    block = toy.build(app, [tx, tx, "junk", None, toy.bump("c", 2), tx], rejected=rejected)
    assert [t.payload["n"] for t in block.txs] == [1, 2]
    assert rejected == []  # a repeat of something that is in the block is not reported as invalid


def test_build_block_respects_the_transaction_count_limit(toy, app):
    limit = toy.genesis.params.max_txs_per_block
    txs = [toy.bump("c", n) for n in range(1, limit + 10)]
    rejected = []
    block = toy.build(app, txs, rejected=rejected)
    assert len(block.txs) == limit and list(block.txs) == txs[:limit]
    assert rejected == []  # the ones that did not fit are not invalid
    app.apply_block(block)
    assert app.state.get("counter/c") == limit


def test_build_block_respects_the_block_size_limit(toy, app):
    params = toy.genesis.params
    filler = "x" * 700
    txs = [toy.kv(f"k{n:03d}", filler, n) for n in range(params.max_txs_per_block)]
    assert all(len(tx.encode()) <= params.max_tx_bytes for tx in txs)
    assert sum(len(tx.encode()) for tx in txs) > params.max_block_bytes
    rejected = []
    block = toy.build(app, txs + [toy.bump("small", 1)], rejected=rejected)
    assert 0 < len(block.txs) < len(txs) and rejected == []
    assert len(block.encode()) <= params.max_block_bytes
    # as full as it can be: not even the smallest of the left-over large ones would have fitted
    assert len(block.encode()) + min(len(tx.encode()) for tx in txs) + 1 > params.max_block_bytes
    # a small transaction further down the list still gets in
    assert block.txs[-1].type == "counter_bump"
    app.validate_block(block, prev_hash=toy.genesis.hash())


def test_build_block_size_accounting_is_exact(toy):
    """With exactly 200 bytes of room left, a transaction of 199 bytes (plus its comma) fits and one of 200 does not."""
    limit = toy.genesis.params.max_block_bytes
    big = [toy.kv(f"k{n:03d}", "x" * 700, n) for n in range(55)]
    full = toy.build(toy.app(), big)
    assert len(full.txs) == len(big)
    room = limit - len(full.encode())
    assert 2500 < room < 20000
    # medium transactions use up everything except 200 bytes
    medium, nonce = [], len(big)
    while room > 200:
        take = min(room - 200, 1000)  # this transaction and its comma
        if room - 200 - take in range(1, 150):  # do not leave a remainder too small to fill
            take -= 150
        shell = len(toy.kv("m", "", nonce).encode()) + 1
        medium.append(toy.kv("m", "x" * (take - shell), nonce))
        assert len(medium[-1].encode()) + 1 == take
        room -= take
        nonce += 1
    assert room == 200
    filled = toy.build(toy.app(), big + medium)
    assert len(filled.txs) == len(big) + len(medium) and len(filled.encode()) == limit - 200

    shell = len(toy.bump("", 1).encode())
    for size in range(195, 206):
        tail = toy.bump("z" * (size - shell), 1)
        assert len(tail.encode()) == size
        rejected = []
        block = toy.build(toy.app(), big + medium + [tail], rejected=rejected)
        assert rejected == []
        if size <= 199:
            assert block.txs[-1] == tail and len(block.encode()) == limit - 200 + size + 1
        else:
            assert tail not in block.txs and block == filled
        assert len(block.encode()) <= limit
        check_block(block, genesis=toy.genesis, prev_hash=toy.genesis.hash(), prev_time_ms=GENESIS_TIME)


def test_build_block_context(toy):
    seen = []
    app = toy.app()
    app.register("probe", lambda state, ctx: seen.append(ctx), signed=False)
    hooks = []
    app.on_end_block(lambda state, ctx: hooks.append(ctx))
    probes = [unsigned_tx(CHAIN, "probe", {"i": i}) for i in range(3)]
    block = toy.build(app, [probes[0], toy.bump("c", 9), probes[1], probes[2]], time_ms=GENESIS_TIME + 123)
    assert [(c.height, c.time_ms, c.position, c.tx) for c in seen] == [
        (1, GENESIS_TIME + 123, i, probes[i]) for i in range(3)
    ]  # positions are those in the block, not in the candidate list
    assert hooks == [BlockContext(toy.genesis, 1, GENESIS_TIME + 123, block.header.proposer)]


def test_build_block_refuses_arguments_no_valid_block_can_have(toy, app):
    first = toy.extend(app, [toy.bump("c", 1)])
    before = snapshot_of(app)
    with pytest.raises(ChainError, match="height"):
        toy.build(app, [], first, height=3)
    with pytest.raises(ChainError, match="height"):
        toy.build(app, [], first, height=1)
    with pytest.raises(ChainError, match="extend"):
        toy.build(app, [], first, prev_hash=toy.genesis.hash())
    with pytest.raises(ChainError, match="time"):
        toy.build(app, [], first, time_ms=app.last_time_ms)
    with pytest.raises(ChainError, match="proposer"):
        toy.build(app, [], first, proposer=toy.admin.public_key)
    with pytest.raises(ChainError, match="commit"):
        toy.build(app, [], first, last_commit=None)
    with pytest.raises(ChainError, match="commit"):
        toy.build(app, [], first, last_commit=toy.commit_for(first[0], signers=toy.keys[:2]))  # no quorum
    assert snapshot_of(app) == before
    toy.build(app, [], first)


def test_build_block_fails_when_a_hook_fails(toy):
    app = toy.app()

    def picky(state, ctx):
        if state.has("counter/forbidden"):
            raise ValidationError("this block may not end like that")

    app.on_end_block(picky)
    with pytest.raises(ChainError, match="hook rejected"):
        toy.build(app, [toy.bump("forbidden", 1)])
    assert toy.build(app, [toy.bump("fine", 1)]).txs


# -- validate_block: every way a block can be invalid -----------------------------------------


@pytest.fixture
def scene(toy):
    """An application one block in, and a valid second block with three transactions."""
    app = toy.app()
    first = toy.extend(app, [toy.kv("a", 1, 0), toy.bump("c", 1)])
    txs = [toy.kv("b", 2, 1), toy.bump("c", 2), toy.kv("a", 3, 2)]
    block = toy.build(app, txs, first)
    return app, first, block, txs


def assert_invalid(app, block, prev_hash, match):
    before = snapshot_of(app)
    with pytest.raises(ChainError, match=match):
        app.validate_block(block, prev_hash=prev_hash)
    if prev_hash == block.header.prev_hash:
        with pytest.raises(ChainError, match=match):
            app.apply_block(block)
    assert snapshot_of(app) == before


def test_validate_block_accepts_the_valid_block(toy, scene):
    app, first, block, txs = scene
    before = snapshot_of(app)
    after = app.validate_block(block, prev_hash=first[0].hash())
    assert isinstance(after, State) and after.root() == block.header.state_root
    assert after.get("kv/a") == 3 and after.get("counter/c") == 2
    assert snapshot_of(app) == before and app.state.get("kv/a") == 1  # validating commits nothing


@pytest.mark.parametrize("position", [0, 1, 2])
def test_validate_block_rejects_an_invalid_transaction_anywhere(toy, scene, position):
    app, first, block, txs = scene
    for bad in (toy.bump("c", 9), toy.kv("z", 1, 9), toy.kv("z", 1, 3, signer=toy.stranger)):
        changed = list(txs)
        changed.insert(position, bad)
        assert_invalid(app, rebody(block, changed), first[0].hash(), f"transaction {position} is invalid")
    changed = list(txs)
    changed[position] = toy.bump("c", 9)
    assert_invalid(app, rebody(block, changed), first[0].hash(), f"transaction {position} is invalid")


def test_validate_block_rejects_valid_transactions_in_the_wrong_order(toy, scene):
    app, first, block, txs = scene
    assert_invalid(app, rebody(block, [txs[2], txs[1], txs[0]]), first[0].hash(), "transaction 0 is invalid")
    # the same transaction twice is a replay the second time (check_block already refuses the duplicate)
    assert_invalid(app, rebody(block, [txs[0], txs[1], txs[1], txs[2]]), first[0].hash(), "twice")


def test_validate_block_rejects_a_wrong_state_root(toy, scene):
    app, first, block, txs = scene
    for wrong in (bytes(32), app.state_root, first[0].header.state_root, bytes([block.header.state_root[0] ^ 1]) + block.header.state_root[1:]):
        assert_invalid(app, reheader(block, state_root=wrong), first[0].hash(), "state_root")
    # dropping or adding a valid transaction changes the state, so the old root no longer fits
    assert_invalid(app, rebody(block, txs[:2]), first[0].hash(), "state_root")
    assert_invalid(app, rebody(block, txs + [toy.bump("c", 3)]), first[0].hash(), "state_root")
    assert_invalid(app, rebody(block, []), first[0].hash(), "state_root")


def test_validate_block_rejects_unknown_transaction_types(toy, scene):
    app, first, block, txs = scene
    for bad in (unsigned_tx(CHAIN, "mystery", {}), signed_tx(CHAIN, "mystery", {}, toy.admin)):
        assert_invalid(app, rebody(block, txs + [bad]), first[0].hash(), "unknown transaction type")


def test_validate_block_rejects_unsigned_where_a_signature_is_required(toy, scene):
    app, first, block, txs = scene
    bad = unsigned_tx(CHAIN, "kv_set", {"key": "z", "nonce": 3, "value": 1})
    assert_invalid(app, rebody(block, txs + [bad]), first[0].hash(), "must be signed")
    forged = Tx(CHAIN, "kv_set", {"key": "z", "nonce": 3, "value": 1}, signer=toy.admin.public_key, signature=bytes(64))
    assert_invalid(app, rebody(block, txs + [forged]), first[0].hash(), "invalid signature")


def test_validate_block_rejects_signed_where_no_signature_is_allowed(toy, scene):
    app, first, block, txs = scene
    bad = signed_tx(CHAIN, "counter_bump", {"counter": "c", "n": 3}, toy.admin)
    assert_invalid(app, rebody(block, txs + [bad]), first[0].hash(), "must not be signed")


def test_validate_block_rejects_transactions_for_another_chain(toy, scene):
    app, first, block, txs = scene
    for bad in (toy.bump("c", 3, chain_id="other-chain"), toy.kv("z", 1, 3, chain_id="other-chain")):
        assert_invalid(app, rebody(block, txs + [bad]), first[0].hash(), "another chain")


def test_validate_block_rejects_oversized_transactions(toy, scene):
    app, first, block, txs = scene
    assert_invalid(app, rebody(block, txs + [toy.kv("z", "x" * 1100, 3)]), first[0].hash(), "max_tx_bytes")


def test_validate_block_rejects_blocks_in_the_wrong_place(toy, scene):
    app, first, block, txs = scene
    assert_invalid(app, reheader(block, height=3), first[0].hash(), "height")
    assert_invalid(app, first[0], toy.genesis.hash(), "height")  # the block that is already applied
    assert_invalid(app, block, toy.genesis.hash(), "extend")
    assert_invalid(app, reheader(block, prev_hash=toy.genesis.hash()), toy.genesis.hash(), "extend")
    assert_invalid(app, reheader(block, time_ms=first[0].header.time_ms), first[0].hash(), "time")
    assert_invalid(app, reheader(block, time_ms=GENESIS_TIME), first[0].hash(), "time")
    assert_invalid(app, reheader(block, chain_id="other-chain"), first[0].hash(), "chain")
    assert_invalid(app, reheader(block, proposer=toy.admin.public_key), first[0].hash(), "proposer")
    assert_invalid(app, reheader(block, validators_hash=bytes(32)), first[0].hash(), "validator")
    assert_invalid(app, reheader(block, tx_root=bytes(32)), first[0].hash(), "tx_root")
    for junk in (None, b"block", block.to_obj()):
        with pytest.raises(ChainError, match="not a block"):
            app.validate_block(junk, prev_hash=first[0].hash())
        with pytest.raises(ChainError, match="not a block"):
            app.apply_block(junk)


def test_validate_block_rejects_a_missing_or_bad_last_commit(toy, scene):
    app, first, block, txs = scene

    def with_commit(commit):
        header = dataclasses.replace(block.header, last_commit_hash=commit_hash(commit))
        return Block(header, block.txs, commit)

    assert_invalid(app, with_commit(None), first[0].hash(), "missing the commit")
    assert_invalid(app, with_commit(toy.commit_for(first[0], signers=toy.keys[:2])), first[0].hash(), "valid commit")
    assert_invalid(app, with_commit(toy.commit_for(block)), first[0].hash(), "previous block")
    app.validate_block(with_commit(toy.commit_for(first[0], round_=3, signers=toy.keys[:3])), prev_hash=first[0].hash())


def test_validate_block_rejects_the_block_when_a_hook_fails(toy):
    reference = toy.app()
    block = toy.build(reference, [toy.bump("c", 1)])
    for exception, match in ((ValidationError("no"), "hook rejected"), (ZeroDivisionError("bug"), "hook failed")):
        app = toy.app()

        def hook(state, ctx, exception=exception):
            state.set("hook/was-here", 1)
            raise exception

        app.on_end_block(hook)
        assert_invalid(app, block, toy.genesis.hash(), match)
        assert not app.state.has("hook/was-here")


def test_hooks_run_after_the_transactions_in_the_order_added(toy):
    app = ChainApp(toy.genesis)
    app.register("counter_bump", counter_bump, signed=False)
    app.on_end_block(lambda state, ctx: state.set("order", [state.get("counter/c"), "first"]))
    app.on_end_block(lambda state, ctx: state.set("order", state.get("order") + ["second"]))
    toy.extend(app, [toy.bump("c", 1), toy.bump("c", 2)])
    assert app.state.get("order") == [2, "first", "second"]


def test_a_block_with_no_transactions_is_valid_and_still_runs_the_hooks(toy, app):
    chain = toy.chain(app, [[], [], []])
    assert app.height == 3 and app.state.get("meta/blocks") == 3
    assert len({block.header.state_root for block, _ in chain}) == 3


# -- apply_block --------------------------------------------------------------------------------


def test_apply_block_advances_the_committed_state(toy, scene):
    app, first, block, txs = scene
    app.apply_block(block)
    assert (app.height, app.last_time_ms, app.last_block_hash) == (2, block.header.time_ms, block.hash())
    assert app.state_root == block.header.state_root
    assert app.state.get("kv/a") == 3 and app.state.get("kv/b") == 2 and app.state.get("counter/c") == 2
    with pytest.raises(ChainError, match="height"):
        app.apply_block(block)  # not twice
    assert app.height == 2 and app.state_root == block.header.state_root


def test_apply_block_validates_like_validate_block(toy, scene):
    app, first, block, txs = scene
    before = snapshot_of(app)
    for bad, match in (
        (reheader(block, state_root=bytes(32)), "state_root"),
        (rebody(block, txs + [toy.bump("c", 9)]), "transaction 3 is invalid"),
        (reheader(block, prev_hash=toy.genesis.hash()), "extend"),
        (reheader(block, time_ms=first[0].header.time_ms), "time"),
    ):
        with pytest.raises(ChainError, match=match):
            app.apply_block(bad)
        assert snapshot_of(app) == before


def test_apply_block_after_a_restore_without_the_tip_hash_still_checks_the_last_commit(toy):
    source = toy.app()
    chain = toy.chain(source, [[toy.bump("c", 1)], [toy.bump("c", 2)], [toy.bump("c", 3)]])
    state = State.from_snapshot(chain_state(toy, chain[:2]).to_snapshot())
    app = toy.app(state=state, height=2, last_time_ms=chain[1][0].header.time_ms)
    assert app.last_block_hash is None
    third = chain[2][0]
    unfinal = Block(
        dataclasses.replace(third.header, last_commit_hash=commit_hash(toy.commit_for(chain[1][0], signers=toy.keys[:2]))),
        third.txs, toy.commit_for(chain[1][0], signers=toy.keys[:2]),
    )
    with pytest.raises(ChainError, match="valid commit"):
        app.apply_block(unfinal)
    app.apply_block(third)
    assert app.state_root == source.state_root and app.last_block_hash == third.hash()


def chain_state(toy, chain):
    """The state after ``chain``, computed by a fresh application."""
    app = toy.app()
    for block, _ in chain:
        app.apply_block(block)
    return State.from_snapshot(app.state.to_snapshot())


def test_restore_replaces_the_committed_state(toy):
    source = toy.app()
    chain = toy.chain(source, [[toy.bump("c", 1), toy.kv("a", 1, 0)], [toy.bump("c", 2)], [toy.kv("a", 2, 1)]])
    app = toy.app()
    second = chain[1][0]
    app.restore(chain_state(toy, chain[:2]), height=2, last_time_ms=second.header.time_ms, last_block_hash=second.hash())
    assert (app.height, app.state_root, app.last_block_hash) == (2, second.header.state_root, second.hash())
    app.apply_block(chain[2][0])
    assert snapshot_of(app) == snapshot_of(source)
    for bad in (dict(height=0), dict(height=True), dict(last_time_ms=GENESIS_TIME), dict(last_block_hash=b"x")):
        arguments = dict(height=2, last_time_ms=second.header.time_ms)
        arguments.update(bad)
        with pytest.raises(ChainError):
            app.restore(State(), **arguments)
    with pytest.raises(ChainError):
        app.restore(State().fork(), height=2, last_time_ms=second.header.time_ms)
    assert snapshot_of(app) == snapshot_of(source)  # a refused restore changes nothing


def test_two_applications_agree_and_the_state_does_not_depend_on_how_it_was_reached(toy):
    blocks = [[toy.kv("a", 1, 0), toy.bump("c", 1)], [], [toy.kv("b", {"x": [1, 2]}, 1)], [toy.kv("a", None, 2), toy.bump("d", 1)]]
    one = toy.app()
    chain = toy.chain(one, blocks)
    two = toy.app()
    for block, _ in chain:
        two.validate_block(block, prev_hash=two.last_block_hash)
        two.apply_block(block)
    assert snapshot_of(one) == snapshot_of(two)
    assert [block.header.state_root for block, _ in chain][-1] == one.state_root
    admin = toy.admin.public_key.hex()
    last = chain[-1][0].header
    assert one.state_root == expected_root({
        "kv/b": {"x": [1, 2]}, "counter/c": 1, "counter/d": 1, f"nonce/{admin}": 3, "meta/blocks": 4,
        "meta/last": {"height": 4, "proposer": last.proposer.hex(), "time_ms": last.time_ms},
    })


# -- the read-only view and the returned fork ------------------------------------------------------


def test_state_view_cannot_be_written_through(toy, app):
    toy.extend(app, [toy.kv("a", {"list": [1, 2]}, 0)])
    view = app.state
    assert isinstance(view, ReadOnlyState)
    for name in ("set", "delete", "fork", "commit_into_parent"):
        assert not hasattr(view, name)
    value = view.get("kv/a")
    value["list"].append(3)
    assert view.get("kv/a") == {"list": [1, 2]}
    root = app.state_root
    for key, item in view.iter_prefix("kv/"):
        item["list"].clear()
    assert app.state_root == root and view.get("kv/a") == {"list": [1, 2]}
    assert view.has("kv/a") and "kv/a" in view and len(view) == 4 and view.root() == root
    assert view.proof("kv/a").verify(root) and view.get_bytes("kv/a") == b'{"list":[1,2]}'
    assert State.from_snapshot(view.to_snapshot()).root() == root


def test_changing_the_state_returned_by_validate_block_affects_nothing(toy, scene):
    app, first, block, txs = scene
    after = app.validate_block(block, prev_hash=first[0].hash())
    after.set("kv/a", "vandalised")
    after.delete("counter/c")
    after.set("extra", 1)
    again = app.validate_block(block, prev_hash=first[0].hash())
    assert again.root() == block.header.state_root and again.get("kv/a") == 3
    after.commit_into_parent()  # even pushing the changes up cannot reach the committed state
    assert app.state.get("kv/a") == 1
    app.apply_block(block)
    assert app.state_root == block.header.state_root and app.state.get("kv/a") == 3 and not app.state.has("extra")


# -- executing a block once ---------------------------------------------------------------------------


def counting_app(toy):
    calls = []
    app = toy.app()

    def probe(state, ctx):
        calls.append(ctx.position)
        state.set("probe", (state.get("probe") or 0) + 1)

    app.register("probe", probe, signed=False)
    return app, calls


def test_building_validating_and_applying_a_block_executes_it_once(toy):
    app, calls = counting_app(toy)
    block = toy.build(app, [unsigned_tx(CHAIN, "probe", {"i": i}) for i in range(3)])
    assert calls == [0, 1, 2]
    app.validate_block(block, prev_hash=toy.genesis.hash())
    app.validate_block(block, prev_hash=toy.genesis.hash())
    app.apply_block(block)
    assert calls == [0, 1, 2] and app.state.get("probe") == 3

    # another node sees the block for the first time: one execution for validate + apply
    other, other_calls = counting_app(toy)
    other.validate_block(block, prev_hash=toy.genesis.hash())
    other.apply_block(block)
    assert other_calls == [0, 1, 2] and other.state_root == app.state_root


def test_remembered_executions_are_not_used_for_a_different_block_or_state(toy):
    app, calls = counting_app(toy)
    probes = [unsigned_tx(CHAIN, "probe", {"i": i}) for i in range(4)]
    block = toy.build(app, probes[:2])
    assert calls == [0, 1]
    # the same header over another body is not the remembered block
    with pytest.raises(ChainError, match="tx_root"):
        app.validate_block(Block(block.header, tuple(probes[2:]), None), prev_hash=toy.genesis.hash())
    # a remembered block is still checked against the prev_hash the caller believes in
    with pytest.raises(ChainError):
        app.validate_block(block, prev_hash=bytes(32))
    # once another block is applied, what was remembered is about a state that is gone
    rival = toy.build(app, probes[2:3], time_ms=GENESIS_TIME + 50)
    app.apply_block(rival)
    with pytest.raises(ChainError, match="height"):
        app.apply_block(block)
    assert app.height == 1 and app.state.get("probe") == 1


def test_registering_a_handler_forgets_remembered_executions(toy):
    app = toy.app()
    block = toy.build(app, [])
    app.on_end_block(lambda state, ctx: state.set("late/hook", 1))
    with pytest.raises(ChainError, match="state_root"):  # the block was built before the hook existed
        app.apply_block(block)


def test_many_blocks_are_remembered_only_up_to_a_bound(toy):
    app, calls = counting_app(toy)
    blocks = [toy.build(app, [unsigned_tx(CHAIN, "probe", {"i": i})], time_ms=GENESIS_TIME + 10 + i) for i in range(20)]
    assert len(app._executed) <= 8
    app.apply_block(blocks[0])  # long forgotten: executed again, with the same result
    assert app.height == 1 and app.state_root == blocks[0].header.state_root
