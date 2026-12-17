"""Round 6 review of the client, the four roles and the election commands: every finding and every attack tried.

A. decryption shares are cut by what the chain charges for them (the known item)
B. a trustee's state file: backup, crashes, locks, damaged files
C. the client against a node that lies, stalls or sends too much
D. the voter: secrecy, one vote each, a check that cannot be answered falsely
E. the commands: prompts, --blank, refusals, no secret in any output or traceback
F. roles cannot be confused
"""
import contextlib
import copy
import getpass
import io
import json
import os
import shutil
import stat
import threading
import time
import traceback

import pytest

from medivote.chain.app import ChainApp
from medivote.chain.block import make_block
from medivote.chain.commit import PRECOMMIT, SIG_TAG_VOTE, Commit, CommitSig, vote_sign_bytes
from medivote.chain.genesis import ChainParams, Genesis
from medivote.chain.state import State
from medivote.chain.tx import unsigned_tx
from medivote.chain.validators import Validator, ValidatorSet
from medivote.cli import common, main
from medivote.client.http import (
    NodeClient,
    ProofError,
    ProtocolError,
    TransportError,
    TxLocation,
    TxRefused,
)
from medivote.codec import canonical_bytes
from medivote.crypto import keystore
from medivote.crypto.group import base_mul, scalar_to_bytes
from medivote.crypto.keystore import MIN_SCRYPT_N
from medivote.election import actors, handlers, queries, schema, txs
from medivote.election.actors import (
    BACKUP_NOTICE,
    Administrator,
    Registrar,
    Trustee,
    Voter,
    ballot_cost,
    check_chain_can_run,
    decrypt_batch_size,
    decrypt_share_cost,
    roll_add_size,
)
from medivote.errors import CryptoError, MediVoteError, StorageError, ValidationError
from medivote.protocol import decryption
from medivote.protocol.decryption import DecryptionBatch, make_batch
from medivote.protocol.election import ElectionConfig, TrusteeInfo
from medivote.protocol.roll import max_ring_members
from medivote.protocol.voter import VoterKey, cast_ballot

from .test_cli_main import Prompts, no_secret_in
from .test_client_http import LOOPBACK, Net, Scripted, http_bytes, key, raw, scalar, scripted, small_config  # noqa: F401
from .test_election_actors import STATE_PASSWORD, Cast, Flaky, read_session, read_state_file, wait_time
from .test_election_support import World

DEFAULT_LIMIT = ChainParams().block_cost_limit


@pytest.fixture(autouse=True)
def no_real_prompt(request, monkeypatch):
    """No test here may reach a real terminal: a prompt that was not expected fails."""
    if "prompts" not in request.fixturenames:

        def refuse(prompt="", stream=None):
            raise AssertionError(f"unexpected prompt: {prompt!r}")

        monkeypatch.setattr(getpass, "getpass", refuse)


@pytest.fixture
def prompts(monkeypatch):
    """``getpass.getpass``, the one place the commands ask for a password, answered from a list."""
    fake = Prompts()
    monkeypatch.setattr(getpass, "getpass", fake)
    return fake


@pytest.fixture(scope="module")
def net(tmp_path_factory):
    """One validator with the default limits."""
    net = Net(tmp_path_factory.mktemp("review"), n=1, label="review").start(0)
    try:
        yield net
    finally:
        assert net.failures() == {}
        net.close()


@pytest.fixture(scope="module")
def tight(tmp_path_factory):
    """One validator on a chain whose blocks may cost 40 units of work."""
    net = Net(tmp_path_factory.mktemp("tight"), n=1, label="tight", max_block_cost=40).start(0)
    try:
        yield net
    finally:
        assert net.failures() == {}
        net.close()


def definition(chain_id="review-cost", *, trustees=3, threshold=2, candidates=4, mode="encrypted_ranking", ring_size=4, label="d"):
    rule = "condorcet_irv" if mode == "encrypted_ranking" else "schulze"
    return ElectionConfig(
        chain_id=chain_id,
        title="Definition " + label,
        candidates=tuple(f"Candidate {i}" for i in range(candidates)),
        ballot_mode=mode,
        tally_rule=rule,
        allow_truncation=mode == "encrypted_ranking",
        opens_at_ms=1_900_000_000_000,
        closes_at_ms=1_900_000_100_000,
        registrar=key(label + "-registrar").public_key,
        trustees=tuple(
            TrusteeInfo(f"Trustee {i}", key(f"{label}-trustee-{i}").public_key, base_mul(scalar(f"{label}-transport-{i}")))
            for i in range(1, trustees + 1)
        ),
        threshold=threshold,
        ring_size=ring_size,
        nonce=bytes(16),
    )


# -- A. decryption shares are cut by what the chain charges ----------------------------------------


def slow_decrypt_cost(points, *, trustees, threshold, candidates, ranked):
    """The table of docs/TRANSACTIONS.md ("Cost"), written out once more, independently of the package."""
    base = 2 + trustees // 3 + candidates // 16
    tenths = points * (5 + 4 * threshold + (12 if ranked else 1))
    return base + 3 + 2 * threshold + -(-tenths // 10)


@pytest.mark.parametrize(
    "trustees, threshold, candidates, mode",
    [(1, 1, 2, "encrypted_ranking"), (3, 2, 4, "encrypted_ranking"), (7, 6, 5, "encrypted_ranking"), (32, 32, 64, "encrypted_ranking"), (5, 3, 6, "pairwise")],
)
def test_the_price_of_a_batch_is_the_chains_own_price(trustees, threshold, candidates, mode):
    config = definition(trustees=trustees, threshold=threshold, candidates=candidates, mode=mode, label=f"p{trustees}")
    state = State()
    state.set(schema.k_config(config.election_id), config.to_obj())  # what election_create stores
    for points in (1, 2, 3, 9, 10, 11, 255, 256, 511, 512):
        # the shape of a real transaction: a batch object with that many points
        payload = {"batch": {"first": 0, "points": ["02" + "11" * 32] * points, "proof": {}, "trustee": 1}, "election_id": config.election_id.hex()}
        chain = handlers.election_tx_cost(state, unsigned_tx(config.chain_id, schema.TX_DECRYPT_SHARE, payload))
        assert decrypt_share_cost(config, points) == chain
        assert chain == slow_decrypt_cost(
            points, trustees=trustees, threshold=threshold, candidates=candidates, ranked=mode == "encrypted_ranking"
        )
    for bad in (0, -1, 513, True, 1.0, "1", None):
        with pytest.raises(ValidationError):
            decrypt_share_cost(config, bad)
    with pytest.raises(ValidationError):
        decrypt_share_cost("not a definition", 1)


def test_the_batch_size_is_the_largest_that_costs_half_a_block_and_grows_with_the_limit():
    config = definition(trustees=7, threshold=6, label="size")
    one = decrypt_share_cost(config, 1)
    previous = 0
    for limit in (one, one + 1, 2 * one - 1, 2 * one, 100, 500, DEFAULT_LIMIT, 5000, 10**6):
        size = decrypt_batch_size(config, limit)
        assert 1 <= size <= schema.CHUNK and size >= previous
        previous = size
        if 2 * one > limit:  # not even one position in half a block: one position, a block to itself
            assert size == 1 and decrypt_share_cost(config, 1) <= limit
        else:
            assert decrypt_share_cost(config, size) <= limit // 2
            assert size == schema.CHUNK or decrypt_share_cost(config, size + 1) > limit // 2  # and no smaller than need be
    assert decrypt_batch_size(config, 10**6) == schema.CHUNK
    for bad in (0, -5, True, 2.5, "2000", None):
        with pytest.raises(ValidationError):
            decrypt_batch_size(config, bad)


def test_the_cuts_are_at_the_same_places_for_every_trustee_whatever_is_covered_already():
    assert actors._cut([(0, 512)], 200) == [(0, 200), (200, 200), (400, 112)]
    assert actors._cut([(0, 512), (512, 100)], 512) == [(0, 512), (512, 100)]
    # a trustee that has covered 150..249 already cuts the rest where the others cut
    assert actors._cut([(0, 150), (250, 262)], 200) == [(0, 150), (250, 150), (400, 112)]
    # the second chunk is counted from its own start
    assert actors._cut([(512 + 190, 20)], 200) == [(702, 10), (712, 10)]
    assert actors._cut([(5, 1)], 1) == [(5, 1)] and actors._cut([], 7) == []
    for size in (1, 3, 100, 239, 512):
        pieces = actors._cut([(0, 512), (512, 300)], size)
        covered = [position for first, count in pieces for position in range(first, first + count)]
        assert covered == list(range(812))  # every position once, in order
        assert all(1 <= count <= size for _, count in pieces)
        assert all(first // schema.CHUNK == (first + count - 1) // schema.CHUNK for first, count in pieces)
    for bad in (0, 513, True, None):
        with pytest.raises(ValidationError):
            actors._cut([(0, 5)], bad)


class FakeView:
    """A state a test made by hand, with the two attributes of a ``VerifiedState`` the trustee uses."""

    def __init__(self, data, min_height=0):
        self.data = data
        self.min_height = min_height
        self.last_height = 0

    def get(self, state_key):
        return copy.deepcopy(self.data.get(state_key))

    def has(self, state_key):
        return state_key in self.data


class Bench(Trustee):
    """A trustee whose chain is a dict and whose share is given: only the decryption loop is real."""

    def __init__(self, genesis, sign_key, share, data):
        super().__init__(NodeClient(LOOPBACK, 9, genesis=genesis), sign_key, 1, "no-state-file", "unused")
        self.share = share
        self.data = data
        self.sent = []
        self.share_asked = 0
        self.heights = []

    def _view(self, min_height=0):
        self.heights.append(min_height)
        return FakeView(self.data, min_height)

    def _share(self, view, eid, config, index):
        self.share_asked += 1
        return self.share

    def _send(self, tx):
        self.sent.append(tx)
        return TxLocation(tx_id=tx.tx_id, height=9, index=0, tx=tx, verified=True)


def test_512_positions_at_threshold_6_go_out_in_batches_the_default_chain_takes():
    """The known item: one batch of 512 positions at threshold 6 costs more than a default block may."""
    world = World(label="r6-cut", n_trustees=7, threshold=6, n_voters=2).create()  # the definition is in the state
    config, eid, app = world.config, world.eid, world.app
    assert app.max_block_cost == DEFAULT_LIMIT == 2000
    share = scalar("r6-cut-share")
    bases = [base_mul(i + 1) for i in range(512)]
    data = {schema.k_bases(eid, 0): [point.to_hex() for point in bases]}
    meta = {"positions": 512, "combined": 0, "closed_height": 5}

    whole = txs.decrypt_share(world.chain, eid, make_batch(eid, 1, share, 0, bases), world.trustee_keys[0])
    assert app.tx_cost(whole) == decrypt_share_cost(config, 512) > DEFAULT_LIMIT
    with pytest.raises(ValidationError, match="more than a whole block may"):
        app.check_tx(whole)  # what round 5's trustee sent: refused by every node, for ever

    trustee = Bench(world.genesis, world.trustee_keys[0], share, data)
    planned = trustee._decrypt(eid, config, dict(meta), 1, act=False)
    assert planned.action == "decrypt_share" and "512 position(s) in 3 transaction(s)" in planned.detail and trustee.sent == []
    step = trustee._decrypt(eid, config, dict(meta), 1, act=True)
    assert step.sent and "512 position(s) in 3 transaction(s)" in step.detail
    assert trustee.heights == [5, 5]  # every base read from a state at or after the closing block

    size = decrypt_batch_size(config, DEFAULT_LIMIT)
    covered = []
    for tx in trustee.sent:
        assert tx.type == "decrypt_share" and tx.signer == world.trustee_keys[0].public_key
        cost = app.tx_cost(tx)  # the chain's own price, from its committed state
        assert cost == handlers.election_tx_cost(app.state, tx) <= DEFAULT_LIMIT // 2  # room to spare: two fit a block
        with pytest.raises(ValidationError) as refused:
            app.check_tx(tx)  # this election is not closed in `world`: the handler says so, the price is not the reason
        assert "only while the election is closed" in str(refused.value) and "block may" not in str(refused.value)
        batch = DecryptionBatch.from_obj(tx.payload["batch"])
        first, count = batch.first_position, len(batch.points)
        assert first % size == 0 and count <= size
        assert decryption.verify_batch(eid, base_mul(share), bases[first : first + count], batch)
        covered.extend(range(first, first + count))
    assert covered == list(range(512)) and len(trustee.sent) == 3

    # A trustee that was interrupted goes on with what is missing, cut at the same places.
    cover = "1" * size + "0" * (512 - size)
    again = Bench(world.genesis, world.trustee_keys[0], share, {**data, schema.k_cover(eid, 1, 0): cover})
    again._decrypt(eid, config, dict(meta), 1, act=True)
    firsts = [DecryptionBatch.from_obj(tx.payload["batch"]).first_position for tx in again.sent]
    assert firsts == [DecryptionBatch.from_obj(tx.payload["batch"]).first_position for tx in trustee.sent[1:]]


def test_a_chain_on_which_one_position_cannot_fit_is_refused_clearly_and_nothing_loops():
    config = definition(trustees=7, threshold=6, label="nofit")
    eid = config.election_id
    one = decrypt_share_cost(config, 1)
    with pytest.raises(ValidationError) as refused:
        decrypt_batch_size(config, one - 1)
    message = str(refused.value)
    assert f"costs {one} units" in message and f"may cost {one - 1}" in message  # what is wrong
    assert "max_block_cost" in message and f"at least {2 * one}" in message and "lower threshold" in message  # what to change
    assert decrypt_batch_size(config, one) == 1  # it fits a whole block: one position at a time

    validators = ValidatorSet([Validator(key("nofit-validator").public_key, 1, "v")])
    genesis = Genesis(config.chain_id, 1_800_000_000_000, validators, (key("nofit-admin").public_key,), ChainParams(max_block_cost=one - 1))
    data = {schema.k_bases(eid, 0): [base_mul(i + 1).to_hex() for i in range(3)]}
    meta = {"positions": 3, "combined": 0, "closed_height": 5}
    trustee = Bench(genesis, key("nofit-trustee-1"), scalar("nofit-share"), data)
    for act in (False, True):  # asked what it would do, it does not promise what cannot be done
        started = time.monotonic()
        with pytest.raises(ValidationError, match="cannot take a decryption share of this election"):
            trustee._decrypt(eid, config, dict(meta), 1, act=act)
        assert time.monotonic() - started < 5
    assert trustee.sent == [] and trustee.share_asked == 0  # refused before the share was even read

    # one position per transaction where a whole block takes one and half a block none
    genesis = Genesis(config.chain_id, 1_800_000_000_000, validators, (key("nofit-admin").public_key,), ChainParams(max_block_cost=one))
    trustee = Bench(genesis, key("nofit-trustee-1"), scalar("nofit-share"), data)
    assert trustee._decrypt(eid, config, dict(meta), 1, act=True).sent
    assert [len(tx.payload["batch"]["points"]) for tx in trustee.sent] == [1, 1, 1]


def test_the_price_of_the_largest_ballot_is_the_chains_and_an_election_that_cannot_run_is_named():
    world = World(label="r6-ballot", n_trustees=3, threshold=2, n_voters=2, ring_size=4).create()
    members = max_ring_members(world.config.ring_size)
    payload = {"ballot": {"signature": {"s": ["00"] * members}}, "election_id": world.eid.hex()}
    assert ballot_cost(world.config) == world.app.tx_cost(unsigned_tx(world.chain, "ballot_cast", payload))
    check_chain_can_run(world.config, DEFAULT_LIMIT)  # an ordinary election on a default chain: fine

    # The most expensive ballot there is (10 candidates in pairwise mode: 45 pairs and 120 triples of
    # proofs; the largest ring) fits a default block, so on a default chain this check never trips...
    wide = definition(candidates=10, mode="pairwise", ring_size=256, label="wide")
    most = ballot_cost(wide)
    assert 1000 < most <= DEFAULT_LIMIT
    check_chain_can_run(wide, DEFAULT_LIMIT)
    # ...but a chain with a lower limit could never take it, and says so before the election exists.
    with pytest.raises(ValidationError) as refused:
        check_chain_can_run(wide, most - 1)
    message = str(refused.value)
    assert "cannot take the ballots" in message and f"can cost {most} units" in message
    assert "max_block_cost" in message and "fewer candidates" in message and "smaller ring_size" in message
    check_chain_can_run(wide, most)
    with pytest.raises(ValidationError):
        ballot_cost(None)


def test_an_election_runs_on_a_chain_so_tight_that_every_trustee_needs_two_batches(tight, tmp_path):
    """End to end over a real node: the chain takes the cut batches and combines them into the right result."""
    assert tight.genesis.params.block_cost_limit == 40
    cast = Cast(tight, tmp_path, label="tight", trustees=3, threshold=2, voters=30)
    assert decrypt_share_cost(cast.config, 7) > 20 >= decrypt_share_cost(cast.config, 4)
    # Thirty keys in one roll_add (the registrar's fixed 100 a transaction) would cost 41 units here and
    # be refused by every node for ever: the registrar cuts by cost too, 13 keys a transaction.
    assert roll_add_size(cast.config, 40) == 13
    whole = txs.roll_add(tight.chain_id, cast.eid, cast.entries(), key("tight-registrar"))
    assert handlers.election_tx_cost(actors._Definition(cast.config), whole) == 41
    cast.setup().open()
    assert cast.meta()["roll_count"] == 30
    rankings = [(0, 1, 2, 3), (1, 0, 2, 3), (0, 2, 1, 3), (2, 0, 1, 3), (0, 1, 3, 2), ()]
    for i, ranking in enumerate(rankings):
        assert cast.voter(i).cast(cast.eid, ranking).sent
    cast.close()
    assert cast.meta()["positions"] == 7

    planned = cast.trustee(1).next_step(cast.eid)
    assert "7 position(s) in 2 transaction(s)" in planned.detail
    before = cast.meta()["batches"]
    step = cast.trustee(1).decrypt(cast.eid)
    assert step.sent and cast.meta()["batches"] == before + 2
    view = cast.view()
    sizes = [len(view.get(schema.k_batch(cast.eid, number))["points"]) for number in range(before, before + 2)]
    assert sizes == [4, 3]
    assert cast.trustee(1).decrypt(cast.eid).waiting  # all of trustee 1's are there; nothing is sent twice
    cast.decrypt([2])
    meta = cast.meta()
    assert meta["status"] == schema.STATUS_TALLIED and meta["batches"] == before + 4
    status, result, _ = actors.verified_result(cast.client(), cast.eid)
    assert status == "tallied" and result["ballots"] == 6 and result["spoiled"] == 0
    assert result["tally"] == cast.expected(rankings, result)

    # On this chain an election with 13 trustees could be set up and voted in and never be counted:
    # the administrator is told before it exists.
    hopeless = small_config(tight, label="hopeless", trustees=13, threshold=13)
    assert decrypt_share_cost(hopeless, 1) > 40
    admin = cast.admin()
    for attempt in (admin.create, admin.next_step):
        with pytest.raises(ValidationError, match=r"key ceremony of this election \(dkg_commit\): one costs 45 .* may cost 40"):
            attempt(hopeless)
    assert queries.get_config(cast.view(), hopeless.election_id) is None


def test_the_roll_and_the_key_ceremony_are_priced_before_the_election_exists():
    """What the registrar and the trustees will have to send is checked against the chain's limit at creation."""
    world = World(label="r6-roll", n_trustees=3, threshold=2, n_voters=2, ring_size=4).create()
    config = world.config

    def chain_price(tx_type, payload):
        return world.app.tx_cost(unsigned_tx(world.chain, tx_type, dict(payload, election_id=world.eid.hex())))

    # the registrar: 100 keys a transaction on a default chain (as before), fewer where a block takes less
    assert roll_add_size(config, DEFAULT_LIMIT) == actors.ROLL_ADD_CHUNK == 100
    assert chain_price("roll_add", {"entries": [0] * 100}) <= DEFAULT_LIMIT // 2
    for limit in (5, 9, 10, 40, 41, 200, 257, 258):
        size = roll_add_size(config, limit)
        assert 1 <= size <= 100
        assert chain_price("roll_add", {"entries": [0] * size}) <= max(limit // 2, chain_price("roll_add", {"entries": [0]}))
        if size < 100:
            assert chain_price("roll_add", {"entries": [0] * (size + 1)}) > limit // 2  # the largest that fits
    assert roll_add_size(config, 5) == 1  # a whole block takes one key, half a block none
    with pytest.raises(ValidationError, match="add a voter to the roll of this election: one costs 5 .* may cost 4"):
        roll_add_size(config, 4)
    for bad in (0, -1, True, None, 2.5, 10**13):
        with pytest.raises(ValidationError):
            roll_add_size(config, bad)
    with pytest.raises(ValidationError):
        roll_add_size(None, 100)

    # the key ceremony: each of its five messages at the chain's own price
    n, t = 3, 2
    shapes = {
        "dkg_precommit": {},
        "dkg_commit": {"commitment": {"coefficients": [0] * t}},
        "dkg_shares": {"shares": {"boxes": [0] * n}},
        "dkg_complaint": {},
        "dkg_ready": {},
    }
    dearest = max(chain_price(tx_type, payload) for tx_type, payload in shapes.items())
    assert dearest == chain_price("dkg_complaint", {}) == 11
    assert (ballot_cost(config), decrypt_share_cost(config, 1)) == (15, 13)
    check_chain_can_run(config, 15)  # everything fits, the largest ballot only just
    with pytest.raises(ValidationError, match="cannot take the ballots of this election"):
        check_chain_can_run(config, 14)
    with pytest.raises(ValidationError, match="cannot take a decryption share of this election"):
        check_chain_can_run(config, 12)
    with pytest.raises(ValidationError, match=r"key ceremony of this election \(dkg_complaint\): one costs 11 .* may cost 10"):
        check_chain_can_run(config, 10)
    with pytest.raises(ValidationError, match=r"\(dkg_complaint\): one costs 11 .* may cost 2 .* to at least 22, or .* fewer trustees"):
        check_chain_can_run(config, 2)  # the dearest of the five is named, so the advice holds for all of them
    for bad in (0, True, None, 10**13):
        with pytest.raises(ValidationError):
            check_chain_can_run(config, bad)

    # On a default chain nothing a valid definition can ask for is refused: the largest board there is.
    widest = definition(trustees=32, threshold=32, candidates=10, mode="pairwise", ring_size=256, label="widest")
    check_chain_can_run(widest, DEFAULT_LIMIT)
    check_chain_can_run(definition(trustees=32, threshold=32, candidates=64, ring_size=256, label="longest"), DEFAULT_LIMIT)


# -- B. a trustee's state file ---------------------------------------------------------------------


class Watching(Flaky):
    """A client that notes, for every transaction it is asked to send, what the state file held at that moment."""

    def __init__(self, *args, path, **kwargs):
        super().__init__(*args, **kwargs)
        self.path = path
        self.noted = []

    def submit(self, tx):
        present = os.path.exists(self.path)
        mode = stat.S_IMODE(os.stat(self.path).st_mode) if present else None
        record = read_state_file(self.path)[1] if present else None
        self.noted.append((tx, mode, record))
        return super().submit(tx)


def test_the_state_file_is_on_disk_before_anything_of_it_is_sent_and_a_crash_in_between_loses_nothing(net, tmp_path):
    cast = Cast(net, tmp_path, label="first", trustees=2, threshold=2, voters=2)
    cast.create()
    path = cast.state_path(1)
    watching = Watching(LOOPBACK, net.port(0), genesis=net.genesis, path=path)
    planned = cast.trustee(1).next_step(cast.eid)
    assert planned.action == "dkg_precommit" and "back the state file up" in planned.detail and not path.exists()

    watching.down = True  # the program stops between "written" and "sent"
    with pytest.raises(TransportError):
        cast.trustee(1, client=watching).step(cast.eid)
    (tx, mode, record), = watching.noted
    assert tx.type == "dkg_precommit" and mode == 0o600 and record["shares"] is None  # written first, private
    saved = path.read_bytes()
    assert cast.view().get(schema.k_dkg_hash(cast.eid, 1)) is None
    assert sorted(os.listdir(tmp_path)) == [path.name, path.name + ".lock"]  # no temporary file left behind

    with pytest.raises(TransportError):  # started again, the node still away: the same file, the same hash
        cast.trustee(1, client=watching).step(cast.eid)
    assert path.read_bytes() == saved and watching.noted[1][0].tx_id == tx.tx_id

    watching.down = False
    step = cast.trustee(1, client=watching).step(cast.eid)
    assert step.sent and step.action == "dkg_precommit" and watching.noted[2][0].tx_id == tx.tx_id
    assert BACKUP_NOTICE in step.detail and "back up the state file now" in step.detail  # told at the moment it matters
    session = read_session(cast, 1)
    assert cast.view().get(schema.k_dkg_hash(cast.eid, 1)) == session.commit_hash.hex() == tx.payload["commitment_hash"]
    assert path.read_bytes() == saved  # sending changed nothing in it

    # The rest of the ceremony, every step of trustee 1 through the watching client: whatever is sent
    # was in the file before, and there is one commitment and one shares message.
    for _ in range(8):
        cast.trustee(2).run(cast.eid)
        cast.trustee(1, client=watching).run(cast.eid)
        if cast.meta()["dkg_complete"]:
            break
    assert cast.meta()["dkg_complete"]
    sent = {}
    for tx, mode, record in watching.noted:
        assert mode == 0o600 and record is not None
        sent.setdefault(tx.type, []).append((tx, record))
    assert set(sent) == {"dkg_precommit", "dkg_commit", "dkg_shares", "dkg_ready"}
    assert len({tx.tx_id for tx, _ in sent["dkg_commit"]}) == 1 and len({tx.tx_id for tx, _ in sent["dkg_shares"]}) == 1
    commit_tx, _ = sent["dkg_commit"][0]
    assert commit_tx.payload["commitment"] == session.commitment.to_obj()
    shares_tx, record = sent["dkg_shares"][0]
    assert record["shares"] == shares_tx.payload["shares"]  # the one shares message was in the file when it was sent
    _, record = sent["dkg_ready"][0]
    keys = [trustee.transport_key for trustee in cast.config.trustees]
    at_ready = actors.TrusteeSession.restore(cast.eid, 2, keys, 1, scalar("first-transport-1"), bytes.fromhex(record["session"]))
    assert base_mul(at_ready.final_share()) == queries.get_verification_keys(cast.view(), cast.eid)[0]


def test_a_copy_of_the_state_file_made_after_the_first_step_is_enough_for_everything_later(net, tmp_path):
    """What the trustee is told ("a copy made now is enough") is true, at the three places it could fail."""
    cast = Cast(net, tmp_path, label="backup", trustees=2, threshold=2, voters=4)
    cast.create()
    path = cast.state_path(1)
    assert cast.trustee(1).step(cast.eid).action == "dkg_precommit"
    backup = path.read_bytes()

    def restore():
        path.write_bytes(backup)
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600 and read_state_file(path)[1]["shares"] is None

    cast.run_trustees(lambda meta: meta["dkg_shares"] == 2)
    dealt = cast.view().get(schema.k_dkg_shares(cast.eid, 1))
    assert dealt is not None and read_state_file(path)[1]["shares"] == dealt
    restore()  # 1: the copy holds no shares message, the chain does: nothing is dealt a second time
    cast.ceremony()
    assert cast.view().get(schema.k_dkg_shares(cast.eid, 1)) == dealt
    commitment = cast.view().get(schema.k_dkg_commit(cast.eid, 1))

    restore()  # 2: the copy holds no final share: it is worked out again from the public ceremony
    cast.enrol()
    cast.ring_seed()
    assert cast.view().get(schema.k_dkg_commit(cast.eid, 1)) == commitment
    cast.open()
    rankings = [(0, 1, 2, 3), (1, 0, 2, 3), (0, 2, 1, 3), (2, 0, 1, 3)]
    for i, ranking in enumerate(rankings):
        cast.voter(i).cast(cast.eid, ranking)
    cast.close()
    restore()  # 3: and it decrypts (both trustees are needed here)
    cast.decrypt([1, 2])
    _, result, _ = actors.verified_result(cast.client(), cast.eid)
    assert result is not None and result["tally"] == cast.expected(rankings, result)


def test_a_symbolic_link_at_the_lock_is_refused_not_followed(net, tmp_path):
    cast = Cast(net, tmp_path, label="link", trustees=2, threshold=2, voters=2)
    cast.create()
    path = cast.state_path(1)
    elsewhere = tmp_path / "somewhere-else"
    os.symlink(elsewhere, str(path) + ".lock")
    with pytest.raises(StorageError, match="its lock cannot be opened"):
        cast.trustee(1).step(cast.eid)
    assert not elsewhere.exists() and not path.exists()  # nothing was made through the link, nothing was sent
    assert cast.view().get(schema.k_dkg_hash(cast.eid, 1)) is None
    os.unlink(str(path) + ".lock")

    os.symlink(tmp_path / "no-such-file", path)  # and a state file that is a dangling link is not "no state file"
    with pytest.raises((StorageError, MediVoteError)):
        cast.trustee(1).step(cast.eid)
    assert os.path.islink(path) and cast.view().get(schema.k_dkg_hash(cast.eid, 1)) is None
    os.unlink(path)
    assert cast.trustee(1).step(cast.eid).sent
    assert not os.path.islink(path) and stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_a_damaged_truncated_or_foreign_state_file_is_refused_with_a_reason_and_left_as_it_is(net, tmp_path):
    cast = Cast(net, tmp_path, label="damage", trustees=2, threshold=2, voters=2)
    cast.create()
    path = cast.state_path(1)
    for i in (1, 2):
        assert cast.trustee(i).step(cast.eid).sent  # both hashes: trustee 1 would publish its commitment next
    good = path.read_bytes()
    obj = json.loads(good)

    def flipped(field):
        changed = dict(obj)
        changed[field] = ("0" if obj[field][0] != "0" else "1") + obj[field][1:]
        return canonical_bytes(changed)

    other = Cast(net, tmp_path, label="damage-other", trustees=2, threshold=2, voters=2)
    other.create()
    assert other.trustee(1).step(other.eid).sent
    foreign = other.state_path(1).read_bytes()

    cases = [
        (good[: len(good) // 2], StorageError, "key file"),  # truncated
        (b"", StorageError, "key file"),  # emptied
        (good + b"\n", StorageError, "key file"),  # something appended
        (flipped("ct"), CryptoError, "wrong password or corrupted"),
        (flipped("nonce"), CryptoError, "wrong password or corrupted"),
        (flipped("salt"), CryptoError, "wrong password or corrupted"),
    ]
    for data, error, reason in cases:
        path.write_bytes(data)
        with pytest.raises(error, match=reason):
            cast.trustee(1).step(cast.eid)
        with pytest.raises(error, match=reason):
            cast.trustee(1).next_step(cast.eid)
        assert path.read_bytes() == data  # not reset, not replaced
    path.write_bytes(good)
    wrong = Trustee(cast.client(), key("damage-trustee-1"), scalar("damage-transport-1"), path, "not the password", scrypt_n=MIN_SCRYPT_N)
    with pytest.raises(CryptoError, match="wrong password or corrupted") as caught:
        wrong.step(cast.eid)
    assert "not the password" not in str(caught.value)

    # another election's state file under this name: the key file's public label could be swapped, the
    # election id inside the encryption cannot
    path.write_bytes(foreign)
    with pytest.raises(ValidationError, match="cannot be used|another election|not the one the election names|another trustee"):
        cast.trustee(1).step(cast.eid)
    assert path.read_bytes() == foreign
    assert cast.view().get(schema.k_dkg_commit(cast.eid, 1)) is None  # none of this sent anything

    # A symbolic link where the state file belongs.  One that leads nowhere is not "no state file yet"
    # (a new polynomial would be made, and the commitment hash on the chain is of the old one), and
    # nothing is created where it points.
    path.unlink()
    nowhere = tmp_path / "planted-target.json"
    path.symlink_to(nowhere)
    with pytest.raises(StorageError):
        cast.trustee(1).step(cast.eid)
    assert path.is_symlink() and not nowhere.exists()
    # One that leads to the real file (a state file kept on another disk) is read, and the next save
    # puts a private regular file in the link's place rather than writing through it.
    kept = tmp_path / "kept-elsewhere.json"
    kept.write_bytes(good)
    path.unlink()
    path.symlink_to(kept)
    assert cast.trustee(1).step(cast.eid).action == "dkg_commit"
    assert cast.trustee(2).step(cast.eid).action == "dkg_commit"
    assert cast.trustee(1).step(cast.eid).action == "dkg_shares"  # this step saves what it dealt before it sends
    assert kept.read_bytes() == good
    assert not path.is_symlink() and stat.S_IMODE(path.stat().st_mode) == 0o600
    assert "shares" in read_state_file(path)[1]
    assert cast.trustee(1).next_step(cast.eid).waiting  # and it goes on from the file that is there now


def test_the_state_file_of_the_largest_election_fits_the_key_file_format():
    """32 trustees, threshold 32: the file with the dealt shares must not outgrow what the key store writes."""
    n = 32
    secrets_ = [scalar(f"largest-{i}") for i in range(n)]
    keys = [base_mul(secret) for secret in secrets_]
    eid = bytes(range(32))
    session = actors.TrusteeSession(eid, n, keys, 1, secrets_[0])
    record = {
        "election_id": eid.hex(),
        "index": 1,
        "session": (session.export_secret() + bytes(64)).hex(),  # room for the final share it gains later
        "shares": session.shares().to_obj(),
        "version": actors.STATE_VERSION,
    }
    plain = canonical_bytes(record)
    assert len(plain) <= keystore.MAX_SECRET_BYTES
    obj = keystore.encrypt_key(plain, "pw", kind=actors.TRUSTEE_STATE_KIND, public="election x trustee 1", scrypt_n=MIN_SCRYPT_N)
    assert len(canonical_bytes(obj)) <= keystore.MAX_KEYFILE_BYTES


# -- C. the client against a node that lies, stalls or sends too much ------------------------------


def drip(server, data, pause=0.05, limit=6.0):
    """Send ``data`` on the first connection ``server`` keeps open, one byte at a time."""

    def feed():
        deadline = time.monotonic() + limit
        while not server.open and time.monotonic() < deadline:
            time.sleep(0.01)
        try:
            for byte in data:
                if time.monotonic() >= deadline:
                    return
                server.open[0].sendall(bytes([byte]))
                time.sleep(pause)
        except (OSError, IndexError):
            pass

    thread = threading.Thread(target=feed, daemon=True)
    thread.start()
    return thread


STATUS_BODY = canonical_bytes(
    {"chain_id": "c", "genesis_hash": "11" * 32, "height": 3, "time_ms": 5, "tip_hash": "22" * 32, "validators_hash": "33" * 32}
)


@pytest.mark.parametrize(
    "data",
    [
        b"HTTP/1.1 200 OK\r\nX-Slow: " + b"a" * 1000,  # a header that never ends
        b"HTTP/1.1 100 Continue\r\n\r\n" * 100,  # "wait a little" for ever
        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n" % len(STATUS_BODY) + STATUS_BODY,  # a body in drops
    ],
    ids=["header", "continue", "body"],
)
def test_an_answer_that_drips_in_ends_at_the_time_limit_of_the_whole_exchange(scripted, data):
    """Every byte arrives well inside the socket's timeout; only a limit on the whole exchange ends this."""
    server = scripted(lambda method, target, body: None)
    thread = drip(server, data)
    started = time.monotonic()
    with pytest.raises(TransportError, match="in time"):
        server.client(timeout_s=0.5).status()
    assert time.monotonic() - started < 3
    for connection in server.open:
        connection.close()
    thread.join(10)


def test_headers_without_end_and_bytes_after_the_answer(scripted):
    many = "".join(f"X-{i}: 1\r\n" for i in range(200)).encode()
    head = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n" % len(STATUS_BODY)
    with pytest.raises(TransportError):
        scripted(head + many + b"\r\n" + STATUS_BODY).client().status()
    with pytest.raises(TransportError):
        scripted(head + b"X-Long: " + b"a" * 70_000 + b"\r\n\r\n" + STATUS_BODY).client().status()
    with pytest.raises(TransportError):
        scripted(b"HTTP/1.1 " + b"2" * 70_000 + b"\r\n\r\n").client().status()
    # bytes inside the announced length that are not the one JSON value: refused
    for extra in (b" ", b"\n", b"{}", b"\x00"):
        padded = STATUS_BODY + extra
        with pytest.raises(ProtocolError, match="not canonical JSON"):
            scripted(head.replace(b"%d" % len(STATUS_BODY), b"%d" % len(padded)) + b"\r\n" + padded).client().status()
    # bytes after the announced length are never read (one answer per connection)
    assert scripted(head + b"\r\n" + STATUS_BODY + b'{"height":99}' * 50).client().status().height == 3
    # two lengths, or a length that is not plain digits: refused
    for lengths in (b"Content-Length: 5\r\nContent-Length: 5\r\n", b"Content-Length: +5\r\n", b"Content-Length: 0x5\r\n", b"Content-Length: 5 \r\nContent-Length: 6\r\n"):
        with pytest.raises((ProtocolError, TransportError)):
            scripted(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n" + lengths + b"\r\n" + b"12345").client().status()


class Quad:
    """A chain of four validators with one block, built by hand: what a node would answer about it."""

    def __init__(self, chain_id="quad"):
        from medivote import election

        self.keys = sorted((key(f"quad-validator-{i}") for i in range(4)), key=lambda k: k.public_key)
        self.validators = ValidatorSet([Validator(k.public_key, 1, f"v{i}") for i, k in enumerate(self.keys)])
        self.admin = key("quad-admin")
        self.genesis = Genesis(chain_id, 1_800_000_000_000, self.validators, (self.admin.public_key,))
        self.app = ChainApp(self.genesis)
        election.install(self.app)
        self.config = definition(chain_id, label="quad")
        self.block = self.app.build_block(
            height=1,
            time_ms=1_800_000_001_000,
            prev_hash=self.genesis.hash(),
            proposer=self.validators.proposer(1, 0),
            last_commit=None,
            candidates=[txs.election_create(self.config, self.admin)],
        )
        assert len(self.block.txs) == 1
        self.app.apply_block(self.block)
        self.state_key = schema.k_config(self.config.election_id)
        self.target = "/v1/state?key=" + self.state_key.replace("/", "%2F")

    def commit(self, signers, chain_id=None):
        message = vote_sign_bytes(chain_id or self.genesis.chain_id, 1, 0, PRECOMMIT, self.block.hash())
        entries = [{"signature": k.sign(SIG_TAG_VOTE, message).hex(), "validator": k.public_key.hex()} for k in signers]
        template = Commit(1, 0, self.block.hash(), (CommitSig(self.keys[0].public_key, self.keys[0].sign(SIG_TAG_VOTE, message)),))
        return canonical_bytes(dict(template.to_obj(), signatures=entries)).hex()

    def state_answer(self, state_key=None):
        state_key = state_key or self.state_key
        return {
            "height": 1,
            "key": state_key,
            "proof": self.app.state.proof(state_key).to_obj(),
            "state_root": self.app.state.root().hex(),
            "value": self.app.state.get(state_key),
        }

    def node(self, scripted, commit_hex, genesis=None, state=None):  # noqa: F811
        answers = {"/v1/blocks/1": {"block": self.block.encode().hex(), "commit": commit_hex}, self.target: state or self.state_answer()}

        def answer(method, target, body):
            if target in answers:
                return (200, answers[target])
            return (404, {"error": {"code": "not_found", "message": "nothing here"}})

        return scripted(answer).client(genesis=genesis or self.genesis)


def test_a_header_counts_only_with_a_quorum_of_distinct_genesis_validators(scripted):
    quad = Quad()
    a, b, c, d = quad.keys
    honest = quad.node(scripted, quad.commit([a, b, c]))
    answer = honest.verified_state(quad.state_key)
    assert answer.verified and answer.value == quad.config.to_obj()
    assert quad.node(scripted, quad.commit([a, b, c, d])).verified_block(1).hash() == quad.block.hash()

    strangers = sorted((key(f"quad-stranger-{i}") for i in range(4)), key=lambda k: k.public_key)
    refused = {
        "too few": quad.commit([a, b]),
        "one validator": quad.commit([a]),
        "the same validator three times": quad.commit([a, a, a]),
        "two validators, one of them twice": quad.commit([a, b, b]),
        "not in key order": quad.commit([c, b, a]),
        "strangers": quad.commit(strangers),
        "two validators and two strangers": quad.commit(sorted([a, b, *strangers[:2]], key=lambda k: k.public_key)),
        "signed for another chain": quad.commit([a, b, c], chain_id="quad-two"),
    }
    for what, commit_hex in refused.items():
        for attempt in (lambda client: client.verified_block(1), lambda client: client.verified_state(quad.state_key)):
            with pytest.raises((ProofError, ProtocolError)):
                attempt(quad.node(scripted, commit_hex))
        # ...and what is built on it: a verified view, the typed getters
        with pytest.raises((ProofError, ProtocolError)):
            queries.get_config(quad.node(scripted, commit_hex).verified_view(), quad.config.election_id)

    # the validators of another chain with the same name are not this chain's validators
    other_set = ValidatorSet([Validator(k.public_key, 1, f"s{i}") for i, k in enumerate(strangers)])
    other_genesis = Genesis("quad", 1_800_000_000_000, other_set, (quad.admin.public_key,))
    with pytest.raises(ProofError):
        quad.node(scripted, quad.commit([a, b, c]), genesis=other_genesis).verified_block(1)

    # a real block of another chain, properly signed by the very same validators for that chain
    two = Quad("quad-two")
    with pytest.raises(ProofError, match="not a block of this chain"):
        two.node(scripted, two.commit([a, b, c]), genesis=quad.genesis).verified_block(1)
    assert two.node(scripted, two.commit([a, b, c])).verified_block(1).hash() == two.block.hash()


def test_a_true_proof_is_only_worth_something_for_its_own_key_value_and_height(scripted):
    quad = Quad()
    good = quad.commit(quad.keys[:3])
    meta_key = schema.k_meta(quad.config.election_id)
    about_meta = quad.state_answer(meta_key)
    assert about_meta["proof"] is not None

    # the proof of another key, offered as the proof of this one
    as_it_is = dict(about_meta, key=quad.state_key)
    with pytest.raises(ProtocolError, match="another key or value"):
        quad.node(scripted, good, state=as_it_is).verified_state(quad.state_key)
    relabelled = dict(as_it_is, proof=dict(about_meta["proof"], key=quad.state_key))
    with pytest.raises(ProofError, match="state root"):
        quad.node(scripted, good, state=relabelled).verified_state(quad.state_key)

    # this key's proof with another value
    honest = quad.state_answer()
    lie = dict(honest["value"], title="Another title")
    forged = dict(honest, value=lie, proof=dict(honest["proof"], value=canonical_bytes(lie).hex()))
    with pytest.raises(ProofError, match="state root"):
        quad.node(scripted, good, state=forged).verified_state(quad.state_key)

    # a state root the validators did not sign, with a proof that fits it
    lonely = State()
    lonely.set(quad.state_key, lie)
    invented = {"height": 1, "key": quad.state_key, "proof": lonely.proof(quad.state_key).to_obj(), "state_root": lonely.root().hex(), "value": lie}
    with pytest.raises(ProofError, match="state root"):
        quad.node(scripted, good, state=invented).verified_state(quad.state_key)

    # another height: there is no block 2, and height 0 has no header
    with pytest.raises((ProofError, MediVoteError)):
        quad.node(scripted, good, state=dict(honest, height=2)).verified_state(quad.state_key)
    with pytest.raises(ProofError, match="no header"):
        quad.node(scripted, good, state=dict(honest, height=0)).verified_state(quad.state_key)
    # and a view that was told "not before height 5" does not take an answer from height 1
    with pytest.raises(ProofError, match="older than height 5"):
        quad.node(scripted, good).verified_view(min_height=5).get(quad.state_key)
    assert quad.node(scripted, good).verified_view(min_height=1).get(quad.state_key) == honest["value"]


# -- shared by D, E and F ---------------------------------------------------------------------------

KEY_PASSWORD = "the key files' own password 7"


def call(*argv):
    """``main(argv)`` in this process: ``(exit status, standard output, standard error)``."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main([os.fspath(item) for item in argv])
    return code, out.getvalue(), err.getvalue()


def one_error_line(err):
    lines = [line for line in err.splitlines() if not line.startswith("medivote: warning: ")]
    assert len(lines) == 1 and lines[0].startswith("medivote: error: ") and "Traceback" not in err, err
    return lines[0]


def key_file(path, secret, kind, password=KEY_PASSWORD):
    obj = keystore.encrypt_key(secret, password, kind=kind, public=common.public_of(kind, secret), scrypt_n=MIN_SCRYPT_N)
    keystore.save_keyfile(path, obj)
    return path


def password_file(path, password=KEY_PASSWORD):
    path.write_text(password + "\n")
    path.chmod(0o600)
    return path


def fetch(port, method, target, body=None):
    import http.client

    connection = http.client.HTTPConnection(LOOPBACK, port, timeout=10)
    try:
        connection.request(method, target, body=body or None, headers={"Content-Type": "application/json"} if body else {})
        response = connection.getresponse()
        return response.status, json.loads(response.read())
    finally:
        connection.close()


def lying(net, scripted, changes):  # noqa: F811
    """A node in front of ``net``'s that passes everything on, except the GET targets in ``changes``."""
    port = net.port(0)

    def answer(method, target, body):
        if method == "GET" and target in changes:
            change = changes[target]
            return (200, change(fetch(port, "GET", target)[1]) if callable(change) else change)
        return fetch(port, method, target, body)

    return scripted(answer)


def state_target(state_key):
    import urllib.parse

    return "/v1/state?key=" + urllib.parse.quote(state_key, safe="")


def hide(real):
    """The node's true answer for a state key, turned into "there is no such key" at the same height."""
    return dict(real, proof=None, value=None)


class Recording(NodeClient):
    """A client that keeps everything it sends."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.sent = []

    def _exchange(self, method, target, body):
        self.sent.append((method, target, body or b""))
        return super()._exchange(method, target, body)


def full_traceback(error):
    return "".join(traceback.format_exception(type(error), error, error.__traceback__))


# -- D and E. the voter and the commands ------------------------------------------------------------


def test_a_voter_keeps_its_key_votes_once_and_cannot_be_told_a_false_yes(net, tmp_path, scripted, prompts, monkeypatch):  # noqa: F811
    monkeypatch.setattr(common, "SCRYPT_N", MIN_SCRYPT_N)
    cast = Cast(net, tmp_path, label="story", trustees=1, threshold=1, voters=6).setup()
    eid, url = cast.eid, net.url(0)
    secrets_ = [scalar_to_bytes(voter.secret) for voter in cast.voter_keys]
    files = [key_file(tmp_path / f"voter-{i}.json", secrets_[i], "voter") for i in range(6)]
    passwords = password_file(tmp_path / "key-password.txt")

    def voter_args(i, node=url):
        return ("--node", node, "--genesis", net.genesis_path, "--election", eid.hex(), "--voter-key-file", files[i])

    # Before the election is open the chain refuses the ballot: the command fails closed, one line, exit 1.
    code, out, err = call("election", "vote", *voter_args(1), "--password-file", passwords, "Ada")
    assert code == 1 and out == "" and "not open" in one_error_line(err)
    no_secret_in(out + err, KEY_PASSWORD, secrets_[1])
    assert cast.meta()["ballots"] == 0
    cast.open()

    # -- voter 0, through the actor, with everything it sends written down
    recording = Recording(LOOPBACK, net.port(0), genesis=net.genesis)
    voter = Voter(recording, cast.voter_keys[0])
    assert voter.next_step(eid).action == "ballot_cast"
    first = voter.cast(eid, (0, 1, 2, 3))
    assert first.sent and first.done and cast.meta()["ballots"] == 1
    assert voter.check(eid, expected=(0, 1, 2, 3)).on_chain
    said = b"\n".join(target.encode() + b" " + body for _, target, body in recording.sent).decode()
    public = cast.voter_keys[0].public
    secret = cast.voter_keys[0].secret
    # the secret key in no form, and nothing that says which key on the roll is asking
    no_secret_in(said, secrets_[0], str(secret), hex(secret)[2:])
    assert public.to_hex() not in said and public.to_hex()[2:] not in said
    assert [m for m, t, _ in recording.sent if m == "POST"] == ["POST"]  # one ballot went out
    allowed = ("/v1/state?key=", "/v1/blocks/", "/v1/status", "/v1/txs", f"/v1/elections/{eid.hex()}/roll?keys=1")
    assert all(target.startswith(allowed) for _, target, _ in recording.sent)
    assert "Voter(...)" == repr(voter) and str(secret) not in repr(vars(voter)["_key"])

    # -- one vote each: locally, whatever the ranking; and by the chain if forced
    before = len(recording.sent)
    again = voter.cast(eid, (3, 2, 1, 0))
    assert not again.sent and again.done and "already" in again.detail
    assert not any(method == "POST" for method, _, _ in recording.sent[before:])
    assert voter.next_step(eid).done
    second = txs.ballot_cast(net.chain_id, voter.build_ballot(eid, (3, 2, 1, 0)))
    with pytest.raises(TxRefused):
        cast.client().submit(second)
    # a node that hides the first ballot from the voter gets a second one out of it; the chain still counts one
    image_key = schema.k_image(eid, cast.voter_keys[0].key_image(eid).to_hex())
    hiding = lying(net, scripted, {state_target(image_key): hide})
    with pytest.raises(TxRefused):
        Voter(hiding.client(genesis=net.genesis), cast.voter_keys[0]).cast(eid, (3, 2, 1, 0))
    assert cast.meta()["ballots"] == 1

    # -- voter 1: `vote --blank` through the command, the password typed at the prompt
    prompt = f"Password for {files[1]}: "
    code, out, err = call("election", "vote", *voter_args(1), "--blank", "Ada")
    assert code == 2 and "--blank" in one_error_line(err) and prompts.asked == []
    code, out, err = call("election", "vote", *voter_args(1))
    assert code == 2 and "--blank" in one_error_line(err) and prompts.asked == []  # an empty ranking must be asked for
    prompts.will_answer(KEY_PASSWORD)
    code, out, err = call("election", "vote", *voter_args(1), "--blank")
    assert code == 0 and err == "", err
    assert prompts.asked == [prompt] and prompts.answers == []
    assert out.startswith("voter: the ballot is in block ") and "transaction " in out
    no_secret_in(out, KEY_PASSWORD, secrets_[1])
    assert cast.meta()["ballots"] == 2
    prompts.will_answer(KEY_PASSWORD)
    code, out, err = call("election", "vote", *voter_args(1), "--blank", "--json")
    answer = json.loads(out)
    assert code == 0 and not answer["sent"] and answer["done"] and answer["tx_id"] is None and cast.meta()["ballots"] == 2

    # -- a wrong password, an empty one, no terminal: one line, exit 1, and with --debug no secret in the traceback
    prompts.asked.clear()
    prompts.will_answer("not the password 99")
    code, out, err = call("election", "vote", *voter_args(2), "Bo")
    assert code == 1 and out == "" and "wrong password" in one_error_line(err)
    no_secret_in(err, "not the password 99", KEY_PASSWORD, secrets_[2])
    prompts.will_answer("")
    code, out, err = call("election", "vote", *voter_args(2), "Bo")
    assert code == 1 and "must not be empty" in one_error_line(err)

    def no_echo(prompt="", stream=None):
        import warnings

        warnings.warn("cannot switch echo off", getpass.GetPassWarning)
        return KEY_PASSWORD

    monkeypatch.setattr(getpass, "getpass", no_echo)
    code, out, err = call("election", "vote", *voter_args(2), "Bo")
    assert code == 1 and "no terminal" in one_error_line(err) and cast.meta()["ballots"] == 2
    monkeypatch.setattr(getpass, "getpass", prompts)
    prompts.will_answer("not the password 99")
    with pytest.raises(MediVoteError) as caught:
        main(["--debug", "election", "vote", *map(os.fspath, voter_args(2)), "Bo"])
    no_secret_in(full_traceback(caught.value), "not the password 99", KEY_PASSWORD, secrets_[2])
    assert caught.value.__context__ is None or caught.value.__suppress_context__  # nothing hangs on to the cause

    # -- voters 2 and 3 vote; 4 and 5 do not
    for i, names in ((2, ("Bo", "Ada")), (3, ("Cy", "Ada", "Bo", "Di"))):
        code, out, err = call("election", "vote", *voter_args(i), "--password-file", passwords, *names)
        assert code == 0 and "Bo" not in out and "Cy" not in out  # the ranking is never printed
    rankings = [(0, 1, 2, 3), (), (1, 0), (2, 0, 1, 3)]
    prompts.will_answer(KEY_PASSWORD)
    code, out, err = call("election", "verify-vote", *voter_args(1))
    assert code == 0 and "your ballot is on the chain: ballot number 1" in out and "there is no result yet" in out

    # A node may show an older true state (the stated limit): the status it shows is one the chain had.
    meta_key = schema.k_meta(eid)
    while_open = fetch(net.port(0), "GET", state_target(meta_key))[1]

    cast.close()
    assert cast.trustee(1).decrypt(eid).sent
    cast.wait_meta(lambda meta: meta["status"] == schema.STATUS_TALLIED)
    _, result, _ = actors.verified_result(cast.client(), eid)
    assert result["ballots"] == 4 and result["spoiled"] == 0 and result["tally"] == cast.expected(rankings, result)

    # -- verify-vote: a true yes, a true no
    code, out, err = call("election", "verify-vote", *voter_args(1), "--password-file", passwords, "--json")
    yes = json.loads(out)
    assert code == 0 and yes["on_chain"] and yes["included_in_result"] and yes["spoiled"] is False and yes["ballots_in_result"] == 4
    code, out, err = call("election", "verify-vote", *voter_args(2), "--password-file", passwords, "--expect", "Bo", "Ada")
    assert code == 0 and "it was opened and holds the ranking you expected" in out and "Bo" not in out
    code, out, err = call("election", "verify-vote", *voter_args(2), "--password-file", passwords, "--expect", "Ada", "Bo")
    assert code == 1 and "another ranking" in one_error_line(err)
    code, out, err = call("election", "verify-vote", *voter_args(4), "--password-file", passwords)
    assert code == 1 and "no ballot of this key is on the chain" in one_error_line(err)

    # -- ...and no false yes.  A node invents a ballot for voter 4, who did not vote:
    image4 = schema.k_image(eid, cast.voter_keys[4].key_image(eid).to_hex())
    image0 = schema.k_image(eid, cast.voter_keys[0].key_image(eid).to_hex())
    real0 = fetch(net.port(0), "GET", state_target(image0))[1]
    inventions = {
        "another voter's answer": real0,
        "another voter's proof under this key": dict(real0, key=image4),
        "relabelled": dict(real0, key=image4, proof=dict(real0["proof"], key=image4)),
        "no proof": dict(real0, key=image4, proof=None),
    }
    for what, invention in inventions.items():
        liar = lying(net, scripted, {state_target(image4): invention})
        with pytest.raises((ProofError, ProtocolError)):
            Voter(liar.client(genesis=net.genesis), cast.voter_keys[4]).check(eid)
        code, out, err = call("election", "verify-vote", *voter_args(4, f"http://{LOOPBACK}:{liar.port}"), "--password-file", passwords)
        assert code == 1 and "your ballot is on the chain" not in out, what
        one_error_line(err)
    # A node hides the result of a tallied election: said plainly, not "there is no result yet".
    hidden = lying(net, scripted, {state_target(schema.k_result(eid)): hide})
    with pytest.raises(ValidationError, match="withholds the result"):
        Voter(hidden.client(genesis=net.genesis), cast.voter_keys[0]).check(eid)
    code, out, err = call("election", "verify-vote", *voter_args(0, f"http://{LOOPBACK}:{hidden.port}"), "--password-file", passwords)
    assert code == 1 and "withholds the result" in one_error_line(err)
    # A node answers the result from a state before the tally (here: a made-up older height): refused.
    real_result = fetch(net.port(0), "GET", state_target(schema.k_result(eid)))[1]
    finished = cast.meta()["finished_height"]
    older = lying(net, scripted, {state_target(schema.k_result(eid)): dict(real_result, height=finished - 1)})
    with pytest.raises(ProofError):
        Voter(older.client(genesis=net.genesis), cast.voter_keys[0]).check(eid)
    # What a node can do is hide a ballot (a false no) or show an older true state; both are stated limits.
    hide0 = lying(net, scripted, {state_target(image0): hide})
    assert not Voter(hide0.client(genesis=net.genesis), cast.voter_keys[0]).check(eid).on_chain
    stale = lying(net, scripted, {state_target(meta_key): while_open})
    assert Voter(stale.client(genesis=net.genesis), cast.voter_keys[0]).check(eid).status == "setup"


def test_a_trustee_types_its_passwords_at_the_prompt_and_is_told_to_back_the_state_file_up(net, tmp_path, prompts, monkeypatch):
    monkeypatch.setattr(common, "SCRYPT_N", MIN_SCRYPT_N)
    cast = Cast(net, tmp_path, label="typed", trustees=1, threshold=1, voters=2)
    cast.create()
    sign = key_file(tmp_path / "sign.json", key("typed-trustee-1").seed, "trustee-sign", "sign password 1")
    transport = key_file(tmp_path / "transport.json", scalar_to_bytes(scalar("typed-transport-1")), "trustee-transport", "transport password 2")
    state = tmp_path / "typed-state.json"
    argv = (
        "election", "trustee-step", "--node", net.url(0), "--genesis", net.genesis_path, "--election", cast.eid.hex(),
        "--key-file", sign, "--transport-key-file", transport, "--state-file", state,
    )  # fmt: skip
    typed = ["sign password 1", "transport password 2", "state password 3"]
    secrets_ = [*typed, key("typed-trustee-1").seed, scalar_to_bytes(scalar("typed-transport-1"))]

    # a new state file's password is asked for twice, and two different answers write and send nothing
    prompts.will_answer(*typed, "state password 4")
    code, out, err = call(*argv)
    assert code == 1 and "the two passwords are not the same" in one_error_line(err)
    assert prompts.asked == [
        f"Password for {sign}: ",
        f"Password for {transport}: ",
        f"Password for the state file {state}: ",
        f"Password for the state file {state} (again): ",
    ]
    assert not state.exists() and cast.meta()["dkg_hashes"] == 0
    no_secret_in(out + err, *secrets_, "state password 4")

    prompts.asked.clear()
    prompts.will_answer(*typed, "state password 3")
    code, out, err = call(*argv)
    assert code == 0 and err == "" and len(prompts.asked) == 4
    lines = out.splitlines()
    assert lines[0].startswith("trustee: published the commitment hash; back up the state file now")
    assert any(line.startswith("IMPORTANT: copy the state file") and str(state) in line for line in lines)
    assert "cannot be made again" in out and "A copy made now is enough" in out
    no_secret_in(out, *secrets_)
    assert stat.S_IMODE(os.stat(state).st_mode) == 0o600 and cast.meta()["dkg_hashes"] == 1
    assert keystore.decrypt_key(keystore.load_keyfile(state), "state password 3")[0] == actors.TRUSTEE_STATE_KIND

    # afterwards the state file exists: its password is asked for once (with --json the notice is part of
    # "detail", which is the actor's own sentence: see the test of the first step above)
    prompts.asked.clear()
    prompts.will_answer(*typed)
    code, out, err = call(*argv, "--json")
    step = json.loads(out)
    assert code == 0 and step["action"] == "dkg_commit" and step["sent"] and len(prompts.asked) == 3
    assert "IMPORTANT" not in out  # only when the file has just become irreplaceable
    help_text = io.StringIO()
    with contextlib.redirect_stdout(help_text):
        assert main(["election", "trustee-step", "--help"]) == 0
    assert "BACK UP THE STATE FILE as soon as the first step has run" in " ".join(help_text.getvalue().split())

    # a wrong state password: one line, nothing sent, the file as it was; --debug shows no secret
    before = state.read_bytes()
    prompts.will_answer("sign password 1", "transport password 2", "state password 9")
    code, out, err = call(*argv)
    assert code == 1 and "trustee state file: wrong password" in one_error_line(err) and state.read_bytes() == before
    prompts.will_answer("sign password 1", "transport password 2", "state password 9")
    with pytest.raises(MediVoteError) as caught:
        main(["--debug", *map(os.fspath, argv)])
    no_secret_in(full_traceback(caught.value), *secrets_, "state password 9")


def test_a_roll_of_more_than_a_hundred_keys_goes_through_the_command(net, tmp_path, monkeypatch):
    monkeypatch.setattr(common, "SCRYPT_N", MIN_SCRYPT_N)
    cast = Cast(net, tmp_path, label="hundred", trustees=1, threshold=1, voters=130)
    cast.create()
    cast.ceremony()
    registrar = key_file(tmp_path / "registrar.json", key("hundred-registrar").seed, "registrar")
    passwords = password_file(tmp_path / "pw.txt")
    entries = cast.entries()
    listed = tmp_path / "entries.json"
    listed.write_text(json.dumps([entry.to_obj() for entry in entries]))
    argv = (
        "--node", net.url(0), "--genesis", net.genesis_path, "--election", cast.eid.hex(),
        "--key-file", registrar, "--password-file", passwords, "--json",
    )  # fmt: skip
    before = cast.client().status().height
    code, out, err = call("election", "roll-add", *argv, listed)
    step = json.loads(out)
    assert code == 0 and step["sent"] and "added 130 key(s)" in step["detail"]
    assert cast.meta()["roll_count"] == 130
    # two transactions (100 keys and 30), each in a block
    client = cast.client()
    found = [tx for height in range(before + 1, client.status().height + 1) for tx in client.verified_block(height).txs if tx.type == "roll_add"]
    assert sorted(len(tx.payload["entries"]) for tx in found) == [30, 100]
    code, out, err = call("election", "roll-add", *argv, listed)
    assert code == 0 and not json.loads(out)["sent"] and cast.meta()["roll_count"] == 130
    code, out, err = call("election", "roll-seal", *argv, "--count", "129")
    assert code == 1 and "130 key(s), not the 129 expected" in one_error_line(err)
    code, out, err = call("election", "roll-seal", *argv, "--count", "130")
    assert code == 0 and json.loads(out)["sent"] and cast.meta()["roll_sealed"]
    cast.ring_seed()
    sizes = list(queries.ring_sizes(cast.view(), cast.eid))
    rings = cast.meta()["ring_count"]
    assert sum(sizes) == 130 and len(sizes) == rings >= 26 and min(sizes) >= 2  # every key in exactly one ring
    cast.open()
    for i in (0, 77, 129):
        index, members, count = cast.voter(i).find_ring(cast.eid)
        assert count == rings and cast.voter_keys[i].public in members and len(members) == sizes[index]
        assert cast.voter(i).cast(cast.eid, (i % 4,)).sent
    assert cast.meta()["ballots"] == 3


# -- F. roles cannot be confused --------------------------------------------------------------------


def test_a_transaction_signed_with_another_roles_key_is_refused_by_the_actor_and_by_the_chain(net, tmp_path, monkeypatch):
    monkeypatch.setattr(common, "SCRYPT_N", MIN_SCRYPT_N)
    cast = Cast(net, tmp_path, label="roles", trustees=2, threshold=2, voters=3)
    admin, registrar, trustee = net.admin, key("roles-registrar"), key("roles-trustee-1")
    client, chain, eid = cast.client(), net.chain_id, cast.eid

    # locally, with a message that says which role the key does not hold
    with pytest.raises(ValidationError, match="not an administrator of the chain"):
        Administrator(client, registrar)
    with pytest.raises(ValidationError, match="not an administrator of the chain"):
        Administrator(client, trustee)
    # ...and if forced, by the chain
    with pytest.raises(TxRefused):
        client.submit(txs.election_create(cast.config, registrar))
    assert queries.get_config(cast.view(), eid) is None
    cast.create()

    for wrong in (admin, trustee):
        with pytest.raises(ValidationError, match="not the registrar of the election"):
            Registrar(client, wrong).add(eid, cast.entries())
        with pytest.raises(ValidationError, match="not the registrar of the election"):
            Registrar(client, wrong).seal(eid)
        with pytest.raises(TxRefused):
            client.submit(txs.roll_add(chain, eid, cast.entries(), wrong))
    for wrong in (admin, registrar):
        with pytest.raises(ValidationError, match="not a trustee of the election"):
            Trustee(client, wrong, scalar("roles-transport-1"), tmp_path / "wrong.json", STATE_PASSWORD).step(eid)
        with pytest.raises(ValidationError, match="not a trustee of the election"):
            Trustee(client, wrong, scalar("roles-transport-1"), tmp_path / "wrong.json", STATE_PASSWORD).decrypt(eid)
        with pytest.raises(TxRefused):
            client.submit(txs.dkg_precommit(chain, eid, bytes(32), wrong))
    assert not (tmp_path / "wrong.json").exists()  # (the empty lock beside it is made, as the help says)
    # one trustee's signing key with another trustee's seat (its transport key)
    with pytest.raises(ValidationError, match="transport key is not the one"):
        Trustee(client, trustee, scalar("roles-transport-2"), tmp_path / "wrong.json", STATE_PASSWORD).step(eid)
    meta = cast.meta()
    assert meta["roll_count"] == 0 and meta["dkg_hashes"] == 0

    # the commands: a key file of another kind is refused before anything is sent
    passwords = password_file(tmp_path / "pw.txt")
    registrar_file = key_file(tmp_path / "registrar.json", registrar.seed, "registrar")
    admin_file = key_file(tmp_path / "admin.json", admin.seed, "admin")
    config_file = tmp_path / "election.json"
    other = small_config(net, label="roles-other")
    config_file.write_text(json.dumps(other.to_obj()))
    node = ("--node", net.url(0), "--genesis", net.genesis_path)
    code, out, err = call("election", "create", *node, "--config", config_file, "--key-file", registrar_file, "--password-file", passwords)
    assert code == 1 and "admin" in one_error_line(err)
    entry = tmp_path / "entry.json"
    entry.write_text(json.dumps(cast.entries()[0].to_obj()))
    code, out, err = call("election", "roll-add", *node, "--election", eid.hex(), "--key-file", admin_file, "--password-file", passwords, entry)
    assert code == 1 and "registrar" in one_error_line(err)
    assert queries.get_config(cast.view(), other.election_id) is None and cast.meta()["roll_count"] == 0


def test_one_key_in_several_roles_is_not_refused_anywhere():
    """A stated design limit, pinned here so that nobody assumes otherwise: the definition only wants the
    trustees' keys distinct from each other.  An administrator can name its own key as registrar and as a
    trustee's signing key; neither the definition, the actors nor the chain object."""
    shared = key("shared-role-key")
    config = definition(label="shared")
    trustees = (TrusteeInfo("Trustee 1", shared.public_key, config.trustees[0].transport_key), *config.trustees[1:])
    doubled = ElectionConfig(**{**config.__dict__, "registrar": shared.public_key, "trustees": trustees})
    doubled.validate()
    with pytest.raises(ValidationError, match="distinct"):
        ElectionConfig(**{**config.__dict__, "trustees": (trustees[0], TrusteeInfo("T", shared.public_key, config.trustees[1].transport_key), trustees[2])}).validate()
