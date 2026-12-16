"""``ballot_cast``: who may vote, when, how often, and in what order the checks run."""

import dataclasses

import pytest

from medivote.chain.tx import Tx, signed_tx, unsigned_tx
from medivote.crypto.group import G, N
from medivote.election import handlers, queries, schema, txs
from medivote.errors import ValidationError
from medivote.protocol import ballot as ranked_protocol
from medivote.protocol import pairwise as pairwise_protocol
from medivote.protocol.decryption import make_batch
from medivote.protocol.dkg import make_complaint
from medivote.protocol.voter import VoterKey, cast_ballot

from .test_election_support import CHAIN, World, scalar
from .test_election_setup import accepted, other_config, rejected

VOTES = [(0, 1, 2, 3), (1, 0, 2, 3), (2, 1)]


def raw_tx(world, ballot_obj, election_id=None):
    payload = {"ballot": ballot_obj, "election_id": (election_id or world.eid).hex()}
    return unsigned_tx(CHAIN, schema.TX_BALLOT_CAST, payload)


@pytest.fixture(scope="module")
def opened():
    """A ranked election in its voting window; voters 0, 1 and 2 have voted, 3 and 4 have not."""
    world = World(label="ballots-ranked").setup().open()
    world.cast = [world.tx_ballot(i, ranking) for i, ranking in enumerate(VOTES)]
    world.block(world.cast)
    world.fresh = world.ballot(3, (3, 2, 1, 0))
    return world


@pytest.fixture(scope="module")
def opened_pairwise():
    world = World(mode="pairwise", label="ballots-pairwise").setup().open()
    world.cast = [world.tx_ballot(0, (0, 1, 2, 3)), world.tx_ballot(1, (3, 1, 0, 2))]
    world.block(world.cast)
    world.fresh = world.ballot(2, (2, 3, 1, 0))
    return world


def test_accepted_ballots_are_recorded_in_order(opened):
    world = opened
    assert world.status() == "open"
    assert queries.ballot_count(world.state, world.eid) == 3
    stored = list(queries.iter_ballots(world.state, world.eid))
    assert [b.to_obj() for b in stored] == [tx.payload["ballot"] for tx in world.cast]
    for index, voter in enumerate(world.voters[:3]):
        assert queries.ballot_index_of(world.state, world.eid, voter.key_image(world.eid)) == index
    assert not queries.key_image_used(world.state, world.eid, world.voters[3].key_image(world.eid))
    assert queries.get_ballot(world.state, world.eid, 3) is None
    assert queries.get_decryption_bases(world.state, world.eid) == ()  # not fixed before closing
    accepted(world, txs.ballot_cast(CHAIN, world.fresh))


def test_no_second_ballot_from_the_same_key(opened):
    world = opened
    rejected(world, world.cast[0], "already voted")  # the replay
    rejected(world, world.tx_ballot(0, (3, 2, 1, 0)), "already voted")  # a changed mind
    rejected(world, world.tx_ballot(2, ()), "already voted")


def test_ballot_only_inside_the_voting_window(opened):
    world = opened
    opens, closes = world.config.opens_at_ms, world.config.closes_at_ms
    tx = txs.ballot_cast(CHAIN, world.fresh)
    rejected(world, tx, "not open at this block time", time_ms=opens - 1)
    accepted(world, tx, time_ms=opens)
    accepted(world, tx, time_ms=closes - 1)
    rejected(world, tx, "not open at this block time", time_ms=closes)
    rejected(world, tx, "not open at this block time", time_ms=closes + 1)
    assert queries.get_status(world.state, world.eid, opens - 1) == "ready"
    assert queries.get_status(world.state, world.eid, closes - 1) == "open"
    assert queries.get_status(world.state, world.eid, closes) == "closed"


def test_ballot_needs_a_ready_election():
    world = World(label="ballots-unready").create()
    opens = world.config.opens_at_ms
    rejected(world, raw_tx(world, {}), "the election is not open", time_ms=opens)
    world.run_dkg()
    rejected(world, raw_tx(world, {}), "the election is not open", time_ms=opens)  # roll not sealed


def test_ballot_must_not_be_signed(opened):
    world = opened
    payload = {"ballot": world.fresh.to_obj(), "election_id": world.eid.hex()}
    for signer in (world.admin, world.registrar, world.trustee_keys[0]):
        with pytest.raises(ValidationError, match="must not be signed"):
            world.app.check_tx(signed_tx(CHAIN, schema.TX_BALLOT_CAST, payload, signer))


def test_ballot_for_another_election(opened):
    world = opened
    key = queries.get_election_key(world.state, world.eid)
    rings = queries.get_rings(world.state, world.eid)
    elsewhere = other_config(world)
    foreign = cast_ballot(elsewhere, key, rings, world.voters[3], (0, 1, 2, 3))
    rejected(world, txs.ballot_cast(CHAIN, foreign), "unknown election")
    rejected(world, raw_tx(world, foreign.to_obj()), "another election")
    relabelled = dataclasses.replace(foreign, election_id=world.eid)
    rejected(world, txs.ballot_cast(CHAIN, relabelled), "does not verify")
    with pytest.raises(ValidationError, match="chain"):
        world.app.check_tx(Tx("another-chain", schema.TX_BALLOT_CAST, {"ballot": world.fresh.to_obj(), "election_id": world.eid.hex()}))


def test_ballot_ring_index(opened):
    world = opened
    obj = world.fresh.to_obj()
    for index in (1, 2, 2**40 - 1):
        rejected(world, raw_tx(world, {**obj, "ring_index": index}), "ring the election does not have")
    for index in (-1, True, "0", None, 2**40):
        rejected(world, raw_tx(world, {**obj, "ring_index": index}), "ring the election does not have")


def test_ballot_from_outside_the_roll(opened):
    world = opened
    outsider = VoterKey(scalar("outsider"))
    key = queries.get_election_key(world.state, world.eid)
    ring = queries.get_ring(world.state, world.eid, 0)
    fake_ring = tuple(sorted((*ring[1:], outsider.public), key=lambda p: p.to_bytes()))
    forged = cast_ballot(world.config, key, [fake_ring], outsider, (0, 1, 2, 3))
    rejected(world, txs.ballot_cast(CHAIN, forged), "does not verify")


def test_tampered_ballots_do_not_verify(opened):
    world = opened
    good = world.fresh
    box, signature = good.box, good.signature
    flipped = bytes([box.ciphertext[0] ^ 1]) + box.ciphertext[1:]
    variants = [
        dataclasses.replace(good, box=dataclasses.replace(box, ciphertext=flipped)),
        dataclasses.replace(good, box=dataclasses.replace(box, ephemeral=box.ephemeral + G)),
        dataclasses.replace(good, signature=dataclasses.replace(signature, c0=(signature.c0 + 1) % N)),
        dataclasses.replace(
            good, signature=dataclasses.replace(signature, responses=signature.responses[::-1])
        ),
        dataclasses.replace(good, signature=dataclasses.replace(signature, key_image=signature.key_image + G)),
        # the copy attack: another voter's box under this voter's signature
        dataclasses.replace(good, box=next(queries.iter_ballots(world.state, world.eid)).box),
    ]
    for variant in variants:
        rejected(world, txs.ballot_cast(CHAIN, variant), "does not verify")


def test_ballot_decodes_strictly(opened):
    world = opened
    obj = world.fresh.to_obj()
    rejected(world, unsigned_tx(CHAIN, schema.TX_BALLOT_CAST, {"ballot": obj}), "malformed")
    rejected(world, unsigned_tx(CHAIN, schema.TX_BALLOT_CAST, {"ballot": obj, "election_id": world.eid.hex(), "x": 0}), "malformed")
    rejected(world, raw_tx(world, [obj]), "malformed ballot")
    rejected(world, raw_tx(world, {**obj, "extra": 1}), "malformed ranked ballot")
    rejected(world, raw_tx(world, {**obj, "box": {**obj["box"], "ct": obj["box"]["ct"] + "00"}}), "malformed ranked ballot")
    for image in (None, 5, "00" * 33, "02" + "zz" * 32, obj["signature"]["key_image"].upper(), "02" + "00" * 31):
        bad = {**obj, "signature": {**obj["signature"], "key_image": image}}
        rejected(world, raw_tx(world, bad), "malformed key image")
    rejected(world, raw_tx(world, {**obj, "signature": "none"}), "malformed key image")
    short = {**obj, "signature": {**obj["signature"], "s": obj["signature"]["s"][:1]}}
    rejected(world, raw_tx(world, short), "ring size")


def test_cheap_checks_run_before_the_cryptography(opened, monkeypatch):
    """Status, ring index and key image are decided without verifying (or even decoding) the ballot."""

    def explode(*args, **kwargs):
        raise AssertionError("the expensive verification ran")

    monkeypatch.setattr(handlers, "verify_ranked_ballot", explode)
    monkeypatch.setattr(handlers.RankedBallot, "from_obj", explode)
    world = opened
    used = dict(world.cast[0].payload["ballot"])
    rejected(world, raw_tx(world, {**used, "box": "garbage"}), "already voted")
    rejected(world, raw_tx(world, {**used, "ring_index": 9}), "ring the election does not have")
    rejected(world, raw_tx(world, world.fresh.to_obj()), "not open", time_ms=world.config.closes_at_ms)
    rejected(world, raw_tx(world, {}), "ring the election does not have")


def test_setup_and_decryption_are_refused_while_voting(opened):
    world = opened
    complaint = make_complaint(world.eid, 2, 1, world.transport_secrets[1], world.sessions[0].shares().boxes[0])
    for tx in (
        world.tx_commit(1),
        world.tx_shares(1),
        world.tx_ready(1),
        txs.dkg_complaint(CHAIN, world.eid, complaint, world.trustee_keys[1]),
        world.tx_roll_add([VoterKey(scalar("late-voter"))]),
        world.tx_roll_seal(),
    ):
        rejected(world, tx, "setup phase ended")
        rejected(world, tx, "already|sealed", time_ms=world.config.opens_at_ms - 1)
    batch = make_batch(world.eid, 1, world.sessions[0].final_share(), 0, [world.fresh.box.ephemeral])
    rejected(world, txs.decrypt_share(CHAIN, world.eid, batch, world.trustee_keys[0]), "only while the election is closed")
    rejected(world, world.tx_create(), "must open after|already exists")


# -- pairwise mode -------------------------------------------------------------------------


def test_pairwise_ballots_and_running_totals(opened_pairwise):
    world = opened_pairwise
    ballots = list(queries.iter_ballots(world.state, world.eid))
    assert len(ballots) == 2 and all(isinstance(b, pairwise_protocol.PairwiseBallot) for b in ballots)
    totals = pairwise_protocol.add_ballots(world.config, ballots)
    assert world.state.get(schema.k_totals(world.eid)) == [total.to_obj() for total in totals]
    accepted(world, txs.ballot_cast(CHAIN, world.fresh))
    rejected(world, world.cast[1], "already voted")
    rejected(world, world.tx_ballot(0, (3, 2, 1, 0)), "already voted")


def test_pairwise_rejections(opened_pairwise, opened):
    world = opened_pairwise
    good = world.fresh
    rejected(world, raw_tx(world, opened.fresh.to_obj()), "malformed pairwise ballot")  # a ranked ballot
    rejected(opened, raw_tx(opened, good.to_obj()), "malformed ranked ballot")  # and the other way round
    swapped = dataclasses.replace(good, ciphertexts=good.ciphertexts[::-1])
    rejected(world, txs.ballot_cast(CHAIN, swapped), "does not verify")
    lifted = dataclasses.replace(good, ciphertexts=next(queries.iter_ballots(world.state, world.eid)).ciphertexts)
    rejected(world, txs.ballot_cast(CHAIN, lifted), "does not verify")
    obj = good.to_obj()
    rejected(world, raw_tx(world, {**obj, "ciphertexts": obj["ciphertexts"][:-1]}), "exactly 6 ciphertexts")
    rejected(world, raw_tx(world, {**obj, "ring_index": 1}), "ring the election does not have")
    rejected(world, txs.ballot_cast(CHAIN, good), "not open", time_ms=world.config.closes_at_ms)


def test_ranked_protocol_module_is_what_the_chain_verifies_with(opened):
    """Sanity: the stored ballots verify offline against the stored ring and key."""
    world = opened
    key = queries.get_election_key(world.state, world.eid)
    for stored in queries.iter_ballots(world.state, world.eid):
        ring = queries.get_ring(world.state, world.eid, stored.ring_index)
        assert ranked_protocol.verify_ranked_ballot(world.config, key, ring, stored)
