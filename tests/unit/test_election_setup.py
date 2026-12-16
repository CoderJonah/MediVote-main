"""Election creation, the key ceremony and the roll: every rule and every rejection.

Rejections are checked with ``ChainApp.check_tx``, which runs the whole
validation on a fork of the state and throws the fork away, so one world
serves many tests.  Tests that change the chain build their own world.
"""

import dataclasses

import pytest

from medivote.chain.tx import signed_tx, unsigned_tx
from medivote.crypto import kem
from medivote.crypto.group import N, base_mul, scalar_to_bytes
from medivote.crypto.sigma import SigmaProof
from medivote.election import handlers, queries, schema, txs
from medivote.errors import ValidationError
from medivote.protocol.dkg import DkgShares, TrusteeSession, ceremony_result, make_complaint, share_context
from medivote.protocol.roll import roll_digest
from medivote.protocol.voter import VoterKey

from .test_election_support import CHAIN, World, scalar


def rejected(world, tx, match, time_ms=None):
    with pytest.raises(ValidationError, match=match) as caught:
        world.app.check_tx(tx, time_ms=time_ms)
    assert "handler failed" not in str(caught.value)  # a rejection, not a crash


def accepted(world, tx, time_ms=None):
    world.app.check_tx(tx, time_ms=time_ms)


def other_config(world, **changes):
    changes.setdefault("nonce", bytes(range(16)))
    return dataclasses.replace(world.config, **changes)


@pytest.fixture(scope="module")
def created():
    world = World(label="setup-created").create()
    world.make_sessions()
    return world


@pytest.fixture(scope="module")
def committed():
    """Every trustee's commitment is on the chain, nothing else."""
    world = World(label="setup-committed").create()
    world.make_sessions()
    world.block([world.tx_commit(i) for i in (1, 2, 3)])
    return world


@pytest.fixture(scope="module")
def dealt():
    """Commitments and shares of every trustee and a roll of five keys; nobody ready, nothing sealed."""
    world = World(label="setup-dealt").create()
    world.make_sessions()
    world.block([world.tx_commit(i) for i in (1, 2, 3)])
    world.block([world.tx_shares(i) for i in (1, 2, 3)])
    world.block([world.tx_roll_add()])
    return world


# -- election_create -----------------------------------------------------------------


def test_create_records_the_election(created):
    world = created
    assert queries.list_elections(world.state) == (world.eid,)
    assert queries.get_config(world.state, world.eid) == world.config
    assert world.status() == "setup"
    meta = world.meta()
    assert meta["status"] == "setup" and meta["created_height"] == 1 and meta["ballots"] == 0
    assert world.state.get(schema.k_active(world.eid)) == 1
    assert schema.k_config(world.eid).startswith(schema.prefix(world.eid))


def test_create_needs_an_administrator(created):
    world = created
    config = other_config(world)
    accepted(world, txs.election_create(config, world.admin))
    for signer in (world.stranger, world.registrar, world.trustee_keys[0], world.validator):
        rejected(world, txs.election_create(config, signer), "only an administrator")
    with pytest.raises(ValidationError, match="must be signed"):
        world.app.check_tx(unsigned_tx(CHAIN, schema.TX_ELECTION_CREATE, {"config": config.to_obj()}))


def test_create_replay_is_refused(created):
    rejected(created, created.tx_create(), "already exists")


def test_create_must_be_for_this_chain(created):
    foreign = other_config(created, chain_id="another-chain")
    tx = signed_tx(CHAIN, schema.TX_ELECTION_CREATE, {"config": foreign.to_obj()}, created.admin)
    rejected(created, tx, "another chain")


def test_create_must_open_in_the_future(created):
    world = created
    config = other_config(world)
    tx = txs.election_create(config, world.admin)
    accepted(world, tx, time_ms=config.opens_at_ms - 1)
    rejected(world, tx, "must open after", time_ms=config.opens_at_ms)
    rejected(world, tx, "must open after", time_ms=config.opens_at_ms + 5)


def test_create_decodes_strictly(created):
    world = created
    good = other_config(world).to_obj()
    rejected(world, signed_tx(CHAIN, schema.TX_ELECTION_CREATE, {"config": good, "extra": 1}, world.admin), "malformed")
    rejected(world, signed_tx(CHAIN, schema.TX_ELECTION_CREATE, {}, world.admin), "malformed")
    for change in ({"threshold": 4}, {"threshold": True}, {"ring_size": 1}, {"tally_rule": "plurality"}, {"more": 1}):
        rejected(world, signed_tx(CHAIN, schema.TX_ELECTION_CREATE, {"config": {**good, **change}}, world.admin), None)
    missing = dict(good)
    del missing["nonce"]
    rejected(world, signed_tx(CHAIN, schema.TX_ELECTION_CREATE, {"config": missing}, world.admin), "malformed election")


def test_at_most_so_many_elections_in_progress(monkeypatch):
    monkeypatch.setattr(handlers, "MAX_ACTIVE_ELECTIONS", 2)
    world = World(label="setup-many").create()
    world.block([txs.election_create(other_config(world), world.admin)])
    third = txs.election_create(other_config(world, nonce=bytes(16)), world.admin)
    rejected(world, third, "in progress at once")
    assert len(queries.list_elections(world.state)) == 2


@pytest.mark.parametrize(
    "build",
    [
        lambda w, eid: txs.dkg_commit(CHAIN, eid, w.sessions[0].commitment, w.trustee_keys[0]),
        lambda w, eid: txs.dkg_shares(CHAIN, eid, w.sessions[0].shares(), w.trustee_keys[0]),
        lambda w, eid: txs.dkg_ready(CHAIN, eid, w.trustee_keys[0]),
        lambda w, eid: txs.roll_add(CHAIN, eid, [w.voters[0].registration(eid)], w.registrar),
        lambda w, eid: txs.roll_seal(CHAIN, eid, bytes(32), 2, w.registrar),
        lambda w, eid: unsigned_tx(CHAIN, schema.TX_BALLOT_CAST, {"ballot": {}, "election_id": eid.hex()}),
    ],
)
def test_unknown_election(created, build):
    rejected(created, build(created, bytes(32)), "unknown election")


@pytest.mark.parametrize("bad", ["", "00", "AB" * 32, "zz" * 32, 5, None, ["00" * 32]])
def test_election_id_must_be_64_hex_digits(created, bad):
    tx = signed_tx(CHAIN, schema.TX_DKG_READY, {"election_id": bad}, created.trustee_keys[0])
    rejected(created, tx, "election_id must be")


# -- dkg_commit ------------------------------------------------------------------------


def test_commit_wrong_signer(created):
    world = created
    accepted(world, world.tx_commit(1))
    for signer in (world.stranger, world.registrar, world.admin):
        rejected(world, world.tx_commit(1, signer=signer), "not a trustee")
    rejected(world, world.tx_commit(1, signer=world.trustee_keys[1]), "its own commitment")


def test_commit_must_verify(created):
    world = created
    keys = [t.transport_key for t in world.config.trustees]
    elsewhere = TrusteeSession(bytes(32), 2, keys, 1, world.transport_secrets[0])
    rejected(world, world.tx_commit(1, commitment=elsewhere.commitment), "does not verify")
    longer = TrusteeSession(world.eid, 3, keys, 1, world.transport_secrets[0])
    rejected(world, world.tx_commit(1, commitment=longer.commitment), "does not verify")
    good = world.sessions[0].commitment
    forged = dataclasses.replace(good, proof=SigmaProof(good.proof.c, (good.proof.s + 1) % N))
    rejected(world, world.tx_commit(1, commitment=forged), "does not verify")
    swapped = dataclasses.replace(good, coefficients=tuple(reversed(good.coefficients)))
    rejected(world, world.tx_commit(1, commitment=swapped), "does not verify")


def test_commit_decodes_strictly(created):
    world = created
    obj = world.sessions[0].commitment.to_obj()
    for payload in (
        {"commitment": obj},
        {"commitment": obj, "election_id": world.eid.hex(), "x": 1},
        {"commitment": {**obj, "index": True}, "election_id": world.eid.hex()},
        {"commitment": {**obj, "coefficients": []}, "election_id": world.eid.hex()},
        {"commitment": [obj], "election_id": world.eid.hex()},
    ):
        rejected(world, signed_tx(CHAIN, schema.TX_DKG_COMMIT, payload, world.trustee_keys[0]), None)


def test_ceremony_steps_need_the_earlier_ones(created):
    world = created
    rejected(world, world.tx_shares(1), "commitment before its shares")
    rejected(world, world.tx_ready(1), "must be on the chain first")
    complaint = make_complaint(world.eid, 2, 1, world.transport_secrets[1], world.sessions[0].shares().boxes[0])
    rejected(world, txs.dkg_complaint(CHAIN, world.eid, complaint, world.trustee_keys[1]), "has not published")


def test_commit_replay_is_refused(committed):
    rejected(committed, committed.tx_commit(2), "already published a commitment")


# -- dkg_shares ------------------------------------------------------------------------


def test_shares_wrong_signer(committed):
    world = committed
    accepted(world, world.tx_shares(1))
    rejected(world, world.tx_shares(1, signer=world.stranger), "not a trustee")
    rejected(world, world.tx_shares(1, signer=world.registrar), "not a trustee")
    rejected(world, world.tx_shares(1, signer=world.trustee_keys[2]), "its own shares")


def test_shares_must_verify(committed):
    world = committed
    good = world.sessions[0].shares()
    swapped = DkgShares(dealer=1, boxes=tuple(reversed(good.boxes)))  # each box in the other's slot
    rejected(world, world.tx_shares(1, shares=swapped), "does not verify")
    short = DkgShares(dealer=1, boxes=good.boxes[:1])
    rejected(world, world.tx_shares(1, shares=short), "does not verify")
    key3 = world.config.trustees[2].transport_key
    stray = kem.seal(key3, bytes(32), share_context(bytes(32), 1, 3))  # sealed for another election
    rejected(world, world.tx_shares(1, shares=DkgShares(1, (good.boxes[0], stray))), "does not verify")
    rejected(world, world.tx_ready(1), "must be on the chain first")


def test_shares_replay_is_refused(dealt):
    rejected(dealt, dealt.tx_shares(3), "already published its shares")


# -- dkg_ready and the result -----------------------------------------------------------


def test_ready_wrong_signer(dealt):
    world = dealt
    accepted(world, world.tx_ready(1))
    for signer in (world.stranger, world.registrar, world.admin):
        rejected(world, world.tx_ready(1, signer=signer), "not a trustee")
    payload = {"election_id": world.eid.hex(), "index": 1}
    rejected(world, signed_tx(CHAIN, schema.TX_DKG_READY, payload, world.trustee_keys[0]), "malformed")


def test_ceremony_completes_when_every_trustee_is_ready():
    world = World(label="setup-ready").create()
    world.make_sessions()
    world.block([world.tx_commit(i) for i in (1, 2, 3)])
    world.block([world.tx_shares(i) for i in (1, 2, 3)])
    assert world.receive_all() == [[], [], []]
    world.block([world.tx_ready(1)])
    rejected(world, world.tx_ready(1), "already declared")  # replay
    assert queries.get_election_key(world.state, world.eid) is None
    assert queries.get_verification_keys(world.state, world.eid) == ()
    world.block([world.tx_ready(3), world.tx_ready(2)])
    transcript = queries.get_dkg_transcript(world.state, world.eid)
    assert transcript.complete and transcript.ready == (1, 2, 3)
    key, verification = ceremony_result(2, 3, [s.commitment for s in world.sessions], election_id=world.eid)
    assert queries.get_election_key(world.state, world.eid) == key
    assert queries.get_verification_keys(world.state, world.eid) == verification
    assert list(verification) == [base_mul(s.final_share()) for s in world.sessions]
    assert world.status() == "setup"  # the roll is still open
    # the ceremony is over: nothing of it is accepted again
    complaint = make_complaint(world.eid, 2, 1, world.transport_secrets[1], world.sessions[0].shares().boxes[0])
    for tx in (
        world.tx_commit(1),
        world.tx_shares(1),
        world.tx_ready(1),
        txs.dkg_complaint(CHAIN, world.eid, complaint, world.trustee_keys[1]),
    ):
        rejected(world, tx, "already complete")


# -- dkg_complaint -----------------------------------------------------------------------


def bad_share_world(label):
    """Trustee 1 seals a wrong share to trustee 2 (and a good one to trustee 3)."""
    world = World(label=label).create()
    world.make_sessions()
    honest = world.sessions[0].shares()
    wrong = kem.seal(world.config.trustees[1].transport_key, scalar_to_bytes(12345), share_context(world.eid, 1, 2))
    world.block([world.tx_commit(i) for i in (1, 2, 3)])
    world.block([world.tx_shares(1, shares=DkgShares(1, (wrong, honest.boxes[1]))), world.tx_shares(2), world.tx_shares(3)])
    return world


def test_complaint_against_a_cheating_dealer_aborts_the_election():
    world = bad_share_world("setup-bad-dealer")
    transcript = queries.get_dkg_transcript(world.state, world.eid)
    complaints = world.sessions[1].receive(transcript.commitments, transcript.shares)
    assert [(c.complainer, c.dealer) for c in complaints] == [(2, 1)]
    tx = txs.dkg_complaint(CHAIN, world.eid, complaints[0], world.trustee_keys[1])
    rejected(world, txs.dkg_complaint(CHAIN, world.eid, complaints[0], world.trustee_keys[2]), "its own name")
    rejected(world, txs.dkg_complaint(CHAIN, world.eid, complaints[0], world.stranger), "not a trustee")
    world.block([tx])
    assert world.status() == "failed"
    assert world.meta()["failure"] == {"complainer": 2, "dealer": 1, "reason": "dkg_complaint", "verdict": "dealer"}
    assert queries.get_dkg_transcript(world.state, world.eid).complaint == complaints[0]
    assert not world.state.has(schema.k_active(world.eid))
    # final: the replay and everything else is refused, and later blocks change nothing
    for other in (tx, world.tx_ready(3), world.tx_roll_add(), world.tx_commit(1), world.tx_shares(1)):
        rejected(world, other, "the election is failed")
    root = world.app.state_root
    world.block()
    world.block(time_ms=world.config.closes_at_ms + 1)
    assert world.app.state_root == root and world.status() == "failed"
    assert queries.get_result(world.state, world.eid) is None


def test_false_complaint_aborts_the_election_too():
    world = World(label="setup-false-complaint").create()
    world.make_sessions()
    world.block([world.tx_commit(i) for i in (1, 2, 3)])
    world.block([world.tx_shares(i) for i in (1, 2, 3)])
    box = world.sessions[0].shares().boxes[1]  # dealer 1's good share for trustee 3
    complaint = make_complaint(world.eid, 3, 1, world.transport_secrets[2], box)
    world.block([txs.dkg_complaint(CHAIN, world.eid, complaint, world.trustee_keys[2])])
    assert world.status() == "failed"
    assert world.meta()["failure"] == {"complainer": 3, "dealer": 1, "reason": "dkg_complaint", "verdict": "complainer"}


def test_complaint_that_cannot_be_judged_is_invalid(dealt):
    world = dealt
    box = world.sessions[0].shares().boxes[0]
    good = make_complaint(world.eid, 2, 1, world.transport_secrets[1], box)
    accepted(world, txs.dkg_complaint(CHAIN, world.eid, good, world.trustee_keys[1]))
    forged = dataclasses.replace(good, shared=good.shared + good.shared)
    rejected(world, txs.dkg_complaint(CHAIN, world.eid, forged, world.trustee_keys[1]), "cannot be judged")
    unproven = dataclasses.replace(good, proof=SigmaProof(good.proof.c, (good.proof.s + 1) % N))
    rejected(world, txs.dkg_complaint(CHAIN, world.eid, unproven, world.trustee_keys[1]), "cannot be judged")
    # a proof for another slot: trustee 3's complaint replayed in trustee 2's name
    other = make_complaint(world.eid, 3, 1, world.transport_secrets[2], world.sessions[0].shares().boxes[1])
    renamed = dataclasses.replace(other, complainer=2)
    rejected(world, txs.dkg_complaint(CHAIN, world.eid, renamed, world.trustee_keys[1]), "cannot be judged")
    payload = {"complaint": {**good.to_obj(), "dealer": 2}, "election_id": world.eid.hex()}
    rejected(world, signed_tx(CHAIN, schema.TX_DKG_COMPLAINT, payload, world.trustee_keys[1]), None)


def test_no_complaint_after_declaring_the_shares_good():
    world = World(label="setup-ready-then-complain").create()
    world.make_sessions()
    world.block([world.tx_commit(i) for i in (1, 2, 3)])
    world.block([world.tx_shares(i) for i in (1, 2, 3)])
    world.block([world.tx_ready(2)])
    complaint = make_complaint(world.eid, 2, 1, world.transport_secrets[1], world.sessions[0].shares().boxes[0])
    rejected(world, txs.dkg_complaint(CHAIN, world.eid, complaint, world.trustee_keys[1]), "already declared")


# -- the roll ----------------------------------------------------------------------------


def test_roll_add_wrong_signer(dealt):
    world = dealt
    fresh = [VoterKey(scalar("fresh-1"))]
    accepted(world, world.tx_roll_add(fresh))
    for signer in (world.stranger, world.admin, world.trustee_keys[0]):
        rejected(world, world.tx_roll_add(fresh, signer=signer), "not the registrar")


def test_roll_add_refuses_keys_already_on_the_roll(dealt):
    world = dealt
    assert queries.roll_count(world.state, world.eid) == 5
    assert set(queries.get_roll(world.state, world.eid)) == {v.public for v in world.voters}
    rejected(world, world.tx_roll_add(), "already on the roll")  # the replay
    fresh = VoterKey(scalar("fresh-2"))
    rejected(world, world.tx_roll_add([fresh, world.voters[3]]), "already on the roll")
    rejected(world, world.tx_roll_add([fresh, fresh]), "already on the roll")
    mirrored = VoterKey(N - world.voters[2].secret)  # -P: the same x-coordinate
    assert mirrored.public == -world.voters[2].public
    rejected(world, world.tx_roll_add([mirrored]), "negation of a key")
    rejected(world, world.tx_roll_add([fresh, VoterKey(N - fresh.secret)]), "negation of a key")


def test_roll_add_needs_a_proof_of_possession_for_this_election(dealt):
    world = dealt
    fresh = VoterKey(scalar("fresh-3"))
    foreign = fresh.registration(bytes(32))
    rejected(world, txs.roll_add(CHAIN, world.eid, [foreign], world.registrar), "possession")
    stolen = dataclasses.replace(VoterKey(scalar("fresh-4")).registration(world.eid), public=fresh.public)
    rejected(world, txs.roll_add(CHAIN, world.eid, [stolen], world.registrar), "possession")


def test_roll_add_sizes(dealt, monkeypatch):
    world = dealt
    entry = VoterKey(scalar("fresh-5")).registration(world.eid).to_obj()
    for entries in ([], [entry] * 201, {"0": entry}, None):
        payload = {"election_id": world.eid.hex(), "entries": entries}
        rejected(world, signed_tx(CHAIN, schema.TX_ROLL_ADD, payload, world.registrar), "between 1 and 200")
    payload = {"election_id": world.eid.hex(), "entries": [{**entry, "more": 1}]}
    rejected(world, signed_tx(CHAIN, schema.TX_ROLL_ADD, payload, world.registrar), "malformed roll entry")
    with pytest.raises(ValidationError):
        txs.roll_add(CHAIN, world.eid, [], world.registrar)
    monkeypatch.setattr(handlers, "MAX_ROLL_KEYS", 6)
    accepted(world, world.tx_roll_add([VoterKey(scalar("fresh-6"))]))
    rejected(world, world.tx_roll_add([VoterKey(scalar("fresh-6")), VoterKey(scalar("fresh-7"))]), "at most 6 keys")


def test_roll_seal_must_match_the_roll(dealt):
    world = dealt
    accepted(world, world.tx_roll_seal())
    for signer in (world.stranger, world.admin, world.trustee_keys[0]):
        rejected(world, world.tx_roll_seal(signer=signer), "not the registrar")
    rejected(world, world.tx_roll_seal(count=4), "count does not match")
    rejected(world, world.tx_roll_seal(count=6), "count does not match")
    rejected(world, world.tx_roll_seal(digest=bytes(32)), "digest does not match")
    four = roll_digest([v.public for v in world.voters[:4]])
    rejected(world, world.tx_roll_seal(digest=four), "digest does not match")
    for change in ({"count": True}, {"count": "5"}, {"digest": "00"}, {"digest": 7}, {"extra": 0}):
        payload = {"count": 5, "digest": roll_digest(queries.get_roll(world.state, world.eid)).hex(), "election_id": world.eid.hex()}
        rejected(world, signed_tx(CHAIN, schema.TX_ROLL_SEAL, {**payload, **change}, world.registrar), None)


def test_roll_needs_two_voters():
    world = World(label="setup-tiny-roll").create()
    rejected(world, world.tx_roll_seal(), "at least 2 voters")
    world.block([world.tx_roll_add(world.voters[:1])])
    rejected(world, world.tx_roll_seal(), "at least 2 voters")
    world.block([world.tx_roll_add(world.voters[1:2])])
    accepted(world, world.tx_roll_seal())


def test_sealing_stores_the_rings_and_closes_the_roll():
    world = World(label="setup-seal", n_voters=7, ring_size=2).create()
    world.block([world.tx_roll_add(world.voters[:4])])
    world.block([world.tx_roll_add(world.voters[4:])])
    seal = world.tx_roll_seal()
    world.block([seal])
    from medivote.protocol.roll import assign_rings

    expected = assign_rings(world.eid, [v.public for v in world.voters], 2)
    assert queries.get_rings(world.state, world.eid) == expected
    assert queries.ring_sizes(world.state, world.eid) == (2, 2, 3)
    assert queries.ring_count(world.state, world.eid) == 3
    rejected(world, seal, "already sealed")  # the replay
    rejected(world, world.tx_roll_add([VoterKey(scalar("late"))]), "the roll is sealed")
    assert world.status() == "setup"  # no election key yet


# -- time ----------------------------------------------------------------------------------


def test_setup_ends_at_the_opening_time(dealt):
    world = dealt
    opens = world.config.opens_at_ms
    fresh = [VoterKey(scalar("fresh-8"))]
    complaint = make_complaint(world.eid, 2, 1, world.transport_secrets[1], world.sessions[0].shares().boxes[0])
    for tx in (
        world.tx_ready(1),
        world.tx_roll_add(fresh),
        world.tx_roll_seal(),
        txs.dkg_complaint(CHAIN, world.eid, complaint, world.trustee_keys[1]),
    ):
        accepted(world, tx, time_ms=opens - 1)
        rejected(world, tx, "setup phase ended", time_ms=opens)
        rejected(world, tx, "setup phase ended", time_ms=opens + 1)
    assert queries.get_status(world.state, world.eid, opens - 1) == "setup"
    assert queries.get_status(world.state, world.eid, opens) == "failed"  # what the next block will record


def test_commit_and_shares_also_end_at_the_opening_time(created, committed):
    opens = created.config.opens_at_ms
    accepted(created, created.tx_commit(1), time_ms=opens - 1)
    rejected(created, created.tx_commit(1), "setup phase ended", time_ms=opens)
    accepted(committed, committed.tx_shares(1), time_ms=opens - 1)
    rejected(committed, committed.tx_shares(1), "setup phase ended", time_ms=opens)


@pytest.mark.parametrize("ceremony, roll", [(False, True), (True, False), (False, False)])
def test_election_that_is_not_ready_at_its_opening_time_fails(ceremony, roll):
    world = World(label=f"setup-late-{ceremony}-{roll}").create()
    if ceremony:
        world.run_dkg()
    else:
        world.make_sessions()
        world.block([world.tx_commit(i) for i in (1, 2, 3)])
    world.block([world.tx_roll_add()])
    if roll:
        world.block([world.tx_roll_seal()])
    world.block(time_ms=world.config.opens_at_ms - 1)
    assert world.meta()["status"] == "setup" and world.status() == "setup"
    world.block(time_ms=world.config.opens_at_ms)
    assert world.status() == "failed"
    meta = world.meta()
    assert meta["failure"] == {"dkg_complete": ceremony, "reason": "not_ready", "roll_sealed": roll}
    assert meta["finished_height"] == world.app.height
    assert not world.state.has(schema.k_active(world.eid))
    for tx in (world.tx_shares(1), world.tx_ready(1), world.tx_roll_seal()):
        rejected(world, tx, "the election is failed")
    ballot = unsigned_tx(CHAIN, schema.TX_BALLOT_CAST, {"ballot": {}, "election_id": world.eid.hex()})
    rejected(world, ballot, "not open")
    root = world.app.state_root
    world.block(time_ms=world.config.closes_at_ms)
    assert world.app.state_root == root


def test_one_trustee_ceremony():
    world = World(label="setup-solo", n_trustees=1, threshold=1).setup()
    assert world.status() == "ready"
    assert queries.get_election_key(world.state, world.eid) == base_mul(world.sessions[0].final_share())
