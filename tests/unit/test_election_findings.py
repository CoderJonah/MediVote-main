"""Rules the election handlers must enforce on top of the modules they are built on.

Each test here fails if the one check it names is taken out of
``medivote/election/handlers.py`` (or, where the check lives in a protocol
module, if the handler stops calling it the way it must):

* a ballot's nullifier is the pair (link tag, key image) and nothing else;
* the roll refuses a repeated x-coordinate (``P`` and ``-P``);
* a ballot's proofs are bound to its key image, so nobody can re-sign a copy;
* a tally sum whose first component is the point at infinity is an error;
* ``ceremony_result`` is called with the election id;
* ``dkg_shares`` runs ``verify_shares_msg`` and ``commitment.index`` is the signer's;
* an unsigned ballot cannot be replayed, here, in another election or on another chain.
"""

import dataclasses

import pytest

from medivote.chain.app import BlockContext, ChainApp
from medivote.chain.state import State
from medivote.chain.tx import Tx
from medivote.codec import tagged_hash
from medivote.crypto import ring as lsag
from medivote.crypto.group import N
from medivote.election import end_block, handlers, install, queries, schema, txs
from medivote.errors import ValidationError
from medivote.protocol import ballot as ranked_protocol
from medivote.protocol import pairwise as pairwise_protocol
from medivote.protocol.ballot import RankedBallot
from medivote.protocol.dkg import DkgShares, TrusteeSession
from medivote.protocol.pairwise import PairwiseBallot
from medivote.protocol.roll import ring_of
from medivote.protocol.voter import VoterKey

from .test_election_setup import accepted, other_config, rejected
from .test_election_support import CHAIN, World

OTHER_CHAIN = "election-test-2"


def app_on(world, state):
    """A second application whose committed state is ``state`` (a private copy somebody changed)."""
    app = ChainApp(world.genesis, state, world.app.height, world.app.last_time_ms)
    install(app)
    return app


def copy_of(world):
    return State.from_snapshot(world.state.to_snapshot())


@pytest.fixture(scope="module")
def ranked():
    """Two rings (2 and 3 keys); voter 0 has voted, the others have not."""
    world = World(label="findings-ranked", ring_size=2).setup().open()
    assert queries.ring_sizes(world.state, world.eid) == (2, 3)
    world.cast = world.tx_ballot(0, (0, 1, 2, 3))
    world.block([world.cast])
    return world


@pytest.fixture(scope="module")
def pairwise():
    world = World(mode="pairwise", label="findings-pairwise").setup().open()
    world.cast = world.tx_ballot(0, (0, 1, 2, 3))
    world.block([world.cast])
    return world


# -- the nullifier ---------------------------------------------------------------------


def test_the_nullifier_is_the_link_tag_and_the_key_image_and_nothing_else(ranked):
    world = ranked
    voter = world.voters[0]
    image = voter.key_image(world.eid)
    used = dict(world.cast.payload["ballot"])
    assert used["signature"]["key_image"] == image.to_hex()
    # one state key per (election, image): no ring index, no signature bytes, no transaction id in it
    assert world.state.get(schema.k_image(world.eid, image.to_hex())) == 0
    assert [key for key, _ in world.state.iter_prefix(schema.prefix(world.eid) + "image/")] == [
        schema.k_image(world.eid, image.to_hex())
    ]
    # the same key signs again: new signature bytes, new transaction id, the same image
    again = world.tx_ballot(0, (3, 2, 1, 0))
    assert again.tx_id != world.cast.tx_id and again.payload["ballot"]["signature"] != used["signature"]
    rejected(world, again, "already voted")
    # the image under the other ring index is still the same nullifier
    other_ring = 1 - used["ring_index"]
    moved = Tx(CHAIN, schema.TX_BALLOT_CAST, {"ballot": {**used, "ring_index": other_ring}, "election_id": world.eid.hex()})
    rejected(world, moved, "already voted")
    # the link tag is the election id: under another election the same key has another image
    assert voter.key_image(bytes(32)) != image
    assert not queries.key_image_used(world.state, world.eid, voter.key_image(bytes(32)))
    assert queries.key_image_used(world.state, world.eid, image)


def test_the_nullifier_set_is_per_election(ranked):
    """The same key image value recorded for one election does not block another election."""
    world = ranked
    state = copy_of(world)
    image_hex = world.voters[1].key_image(world.eid).to_hex()
    state.set(schema.k_image(bytes(32), image_hex), 0)  # "used" in some other election
    app_on(world, state).check_tx(world.tx_ballot(1, (1, 0, 2, 3)))
    state.set(schema.k_image(world.eid, image_hex), 7)  # used in this one
    with pytest.raises(ValidationError, match="already voted"):
        app_on(world, state).check_tx(world.tx_ballot(1, (1, 0, 2, 3)))


# -- the roll ----------------------------------------------------------------------------


def test_the_roll_refuses_a_repeated_x_coordinate():
    world = World(label="findings-roll").create()
    voter = world.voters[0]
    mirrored = VoterKey(N - voter.secret)
    assert mirrored.public == -voter.public and mirrored.public != voter.public
    assert mirrored.public.to_hex()[2:] == voter.public.to_hex()[2:]  # the same x, the other parity byte
    # both in one transaction, in either order
    rejected(world, world.tx_roll_add([voter, mirrored]), "negation of a key")
    rejected(world, world.tx_roll_add([mirrored, voter]), "negation of a key")
    # across transactions
    world.block([world.tx_roll_add([voter])])
    rejected(world, world.tx_roll_add([mirrored]), "negation of a key")
    rejected(world, world.tx_roll_add([world.voters[1], mirrored]), "negation of a key")
    rejected(world, world.tx_roll_add([voter]), "already on the roll")
    # and the mirrored key is a perfectly good key otherwise: its proof of possession verifies
    lone = World(label="findings-roll-2").create()
    accepted(lone, lone.tx_roll_add([mirrored]))
    assert queries.roll_count(world.state, world.eid) == 1


# -- copied ballots ------------------------------------------------------------------------


def resigned_pairwise_copy(world, victim, thief):
    """``victim``'s ciphertexts and proofs under a fresh, valid ring signature by ``thief``."""
    rings = queries.get_rings(world.state, world.eid)
    index = ring_of(rings, thief.public)
    body = pairwise_protocol._body_obj(world.eid, index, victim.ciphertexts, victim.bit_proofs, victim.triple_proofs)
    signature = lsag.sign(pairwise_protocol._signing_digest(body), rings[index], thief.secret, world.eid)
    return PairwiseBallot(world.eid, index, victim.ciphertexts, victim.bit_proofs, victim.triple_proofs, signature)


def resigned_ranked_copy(world, victim, thief):
    """``victim``'s sealed box under a fresh, valid ring signature by ``thief``."""
    rings = queries.get_rings(world.state, world.eid)
    index = ring_of(rings, thief.public)
    digest = ranked_protocol._signing_digest(world.eid, index, victim.box)
    return RankedBallot(world.eid, index, victim.box, lsag.sign(digest, rings[index], thief.secret, world.eid))


def test_a_pairwise_ballot_cannot_be_copied_and_signed_by_another_voter(pairwise, monkeypatch):
    world = pairwise
    thief = world.voters[2]
    stored = queries.get_ballot(world.state, world.eid, 0)
    copy = resigned_pairwise_copy(world, stored, thief)
    assert copy.key_image == thief.key_image(world.eid) != stored.key_image
    assert not queries.key_image_used(world.state, world.eid, copy.key_image)
    rejected(world, txs.ballot_cast(CHAIN, copy), "does not verify")
    # a ballot still in the mempool is no better a source
    pending = world.ballot(3, (3, 2, 1, 0))
    accepted(world, txs.ballot_cast(CHAIN, pending))
    rejected(world, txs.ballot_cast(CHAIN, resigned_pairwise_copy(world, pending, thief)), "does not verify")

    # What stops the copy is the key image in every proof's context.  With contexts
    # that leave it out, the very same copy would be accepted as the thief's vote.
    monkeypatch.setattr(
        pairwise_protocol, "_bit_context", lambda eid, image, i, j: tagged_hash("test/bit", eid, bytes((i, j)))
    )
    monkeypatch.setattr(
        pairwise_protocol, "_triple_context", lambda eid, image, i, j, k: tagged_hash("test/triple", eid, bytes((i, j, k)))
    )
    weak = world.ballot(3, (3, 2, 1, 0))  # made, like its copy is checked, without the key image
    accepted(world, txs.ballot_cast(CHAIN, resigned_pairwise_copy(world, weak, thief)))


def test_a_ranked_ballot_cannot_be_copied_and_signed_by_another_voter(ranked, monkeypatch):
    world = ranked
    thief = world.voters[2]
    stored = queries.get_ballot(world.state, world.eid, 0)
    copy = resigned_ranked_copy(world, stored, thief)
    assert copy.key_image == thief.key_image(world.eid) != stored.key_image
    rejected(world, txs.ballot_cast(CHAIN, copy), "does not verify")
    pending = world.ballot(3, (3, 2, 1, 0))
    accepted(world, txs.ballot_cast(CHAIN, pending))
    rejected(world, txs.ballot_cast(CHAIN, resigned_ranked_copy(world, pending, thief)), "does not verify")

    monkeypatch.setattr(ranked_protocol, "ballot_context", lambda eid, image: tagged_hash("test/box", eid))
    weak = world.ballot(3, (3, 2, 1, 0))
    accepted(world, txs.ballot_cast(CHAIN, resigned_ranked_copy(world, weak, thief)))


# -- totals at infinity ----------------------------------------------------------------------


def test_a_total_whose_first_component_is_infinity_is_an_error_not_a_zero(pairwise):
    """Two voters who choose their randomness together (r and -r) must not produce a stored total."""
    world = pairwise
    fresh = world.ballot(1, (1, 0, 2, 3))
    tx = txs.ballot_cast(CHAIN, fresh)
    accepted(world, tx)
    for place in (0, 3, 5):
        state = copy_of(world)
        totals = state.get(schema.k_totals(world.eid))
        totals[place]["a"] = (-fresh.ciphertexts[place].a).to_hex()  # as if an earlier ballot had used -r
        state.set(schema.k_totals(world.eid), totals)
        app = app_on(world, state)
        with pytest.raises(ValidationError, match="component at infinity"):
            app.check_tx(tx)
        # the ballots already accepted stand, and another voter's ballot is still accepted
        app.check_tx(world.tx_ballot(2, (2, 1, 0, 3)))
    state = copy_of(world)
    totals = state.get(schema.k_totals(world.eid))
    totals[1]["b"] = (-fresh.ciphertexts[1].b).to_hex()
    state.set(schema.k_totals(world.eid), totals)
    with pytest.raises(ValidationError, match="component at infinity"):
        app_on(world, state).check_tx(tx)


def test_closing_refuses_a_total_without_a_decryption_base(pairwise):
    """A state no handler writes: the hook fails that election; it does not read the total as zero."""
    world = pairwise
    for bad in ("00" * 33, None, 5, "02" + "ab" * 31):
        state = copy_of(world)
        totals = state.get(schema.k_totals(world.eid))
        totals[2]["a"] = bad
        state.set(schema.k_totals(world.eid), totals)
        ctx = BlockContext(world.genesis, world.app.height + 1, world.config.closes_at_ms, world.validator.public_key)
        end_block(state, ctx)
        meta = state.get(schema.k_meta(world.eid))
        assert meta["status"] == "failed" and meta["failure"]["reason"] == "internal_error"
        assert queries.get_result(state, world.eid) is None
        assert queries.get_decryption_bases(state, world.eid) == ()
        assert not state.has(schema.k_active(world.eid))


def test_the_hook_survives_a_record_it_cannot_read(pairwise):
    world = pairwise
    state = copy_of(world)
    state.set(schema.k_meta(world.eid), "not a record")
    ctx = BlockContext(world.genesis, world.app.height + 1, world.config.closes_at_ms, world.validator.public_key)
    end_block(state, ctx)  # must not raise: a block could never be built again
    assert not state.has(schema.k_active(world.eid))
    root = state.root()
    end_block(state, ctx)
    assert state.root() == root


# -- the key ceremony --------------------------------------------------------------------------


def ceremony_world(label):
    """Hashes, commitments and shares of all three trustees; trustees 1 and 2 are ready."""
    world = World(label=label).create().precommit()
    world.block([world.tx_commit(i) for i in (1, 2, 3)])
    world.block([world.tx_shares(i) for i in (1, 2, 3)])
    world.receive_all()
    world.block([world.tx_ready(1), world.tx_ready(2)])
    return world


def test_ceremony_result_is_called_with_the_election_id(monkeypatch):
    """The keys are computed once, when the last commitment arrives, and with the election id."""
    world = World(label="findings-ceremony").create().precommit()
    world.block([world.tx_commit(1), world.tx_commit(2)])
    seen = []
    real = handlers.ceremony_result

    def spy(*args, **kwargs):
        seen.append((args, kwargs))
        return real(*args, **kwargs)

    monkeypatch.setattr(handlers, "ceremony_result", spy)
    assert not world.state.has(schema.k_dkg_keys(world.eid))
    world.block([world.tx_commit(3)])
    assert seen, "the keys were fixed without ceremony_result"
    for args, kwargs in seen:
        assert kwargs.get("election_id") == world.eid
        assert args[:2] == (world.config.threshold, len(world.config.trustees))
    key, verification = real(2, 3, [s.commitment for s in world.sessions], election_id=world.eid)
    assert world.state.get(schema.k_dkg_keys(world.eid)) == {
        "election_key": key.to_hex(),
        "verification_keys": [item.to_hex() for item in verification],
    }
    # the election has no key before every trustee has proven its share against them
    assert queries.get_election_key(world.state, world.eid) is None
    world.block([world.tx_shares(i) for i in (1, 2, 3)])
    world.receive_all()
    world.block([world.tx_ready(i) for i in (1, 2, 3)])
    assert queries.get_dkg_transcript(world.state, world.eid).complete
    assert queries.get_election_key(world.state, world.eid) == key
    assert queries.get_verification_keys(world.state, world.eid) == verification


def test_the_ceremony_does_not_complete_on_a_commitment_proved_for_another_election():
    """What passing the election id buys: the proofs of knowledge are checked again at the end.

    The state is one the handlers would never write (``dkg_commit`` refuses
    such a commitment), so this shows the second line of defence alone.  The
    keys are fixed by the last ``dkg_commit``, so that is where it stands.
    """
    world = World(label="findings-rogue").create().precommit()
    world.block([world.tx_commit(1), world.tx_commit(2)])
    keys = [trustee.transport_key for trustee in world.config.trustees]
    elsewhere = TrusteeSession(bytes(32), 2, keys, 1, world.transport_secrets[0])
    state = copy_of(world)
    state.set(schema.k_dkg_commit(world.eid, 1), elsewhere.commitment.to_obj())
    app = app_on(world, state)
    with pytest.raises(ValidationError):
        app.check_tx(world.tx_commit(3))
    accepted(world, world.tx_commit(3))  # the untouched state gets its keys


def test_dkg_shares_are_verified_by_the_handler(monkeypatch):
    world = World(label="findings-shares").create().precommit()
    world.block([world.tx_commit(i) for i in (1, 2, 3)])
    good = world.sessions[0].shares()
    seen = []
    real = handlers.verify_shares_msg

    def spy(election_id, transport_keys, shares):
        seen.append((election_id, tuple(transport_keys), shares))
        return real(election_id, transport_keys, shares)

    monkeypatch.setattr(handlers, "verify_shares_msg", spy)
    accepted(world, world.tx_shares(1))
    assert seen == [(world.eid, tuple(t.transport_key for t in world.config.trustees), good)]
    # boxes in each other's slots: well-formed, decodable, and wrong
    swapped = DkgShares(dealer=1, boxes=tuple(reversed(good.boxes)))
    rejected(world, world.tx_shares(1, shares=swapped), "shares message does not verify")
    # another dealer's boxes under this dealer's name
    stolen = DkgShares(dealer=1, boxes=world.sessions[1].shares().boxes)
    rejected(world, world.tx_shares(1, shares=stolen), "shares message does not verify")
    # nothing was recorded, so the dealer is not "done"
    assert world.meta()["dkg_shares"] == 0
    monkeypatch.setattr(handlers, "verify_shares_msg", lambda *args: False)
    rejected(world, world.tx_shares(1), "shares message does not verify")


def test_a_commitment_index_is_the_signer_of_the_transaction():
    world = World(label="findings-index").create().precommit()
    for signer in (1, 2, 3):
        for index in (1, 2, 3):
            tx = world.tx_commit(index, signer=world.trustee_keys[signer - 1])
            if signer == index:
                accepted(world, tx)
            else:
                rejected(world, tx, "its own commitment")
    # a valid commitment of trustee 2 cannot be registered by trustee 1 under either name
    theirs = world.sessions[1].commitment
    renamed = dataclasses.replace(theirs, index=1)
    rejected(world, world.tx_commit(1, commitment=renamed), "does not open the hash")
    rejected(world, world.tx_commit(1, commitment=renamed, salt=world.sessions[1].commit_salt), "does not open the hash")
    world.block([world.tx_commit(1)])
    assert [c.index for c in queries.get_dkg_transcript(world.state, world.eid).commitments] == [1]
    # shares and complaints are tied to the signer the same way
    world.block([world.tx_commit(2), world.tx_commit(3)])
    rejected(world, world.tx_shares(2, signer=world.trustee_keys[0]), "its own shares")


# -- replaying a ballot ------------------------------------------------------------------------


def test_a_ballot_cannot_be_replayed_in_another_election_of_the_same_chain():
    world = World(label="findings-two").create()
    second = other_config(world)  # same chain, same roll keys, same trustees: another id
    world.block([txs.election_create(second, world.admin)])
    world.run_dkg().run_roll()
    first, first_id, second_id = world.config, world.eid, second.election_id
    # the second election's setup, with the same keys, then one ballot in it
    world.config, world.eid = second, second_id
    world.run_dkg().run_roll().open()
    cast_second = world.tx_ballot(0, (0, 1, 2, 3))
    world.block([cast_second])
    assert queries.ballot_count(world.state, second_id) == 1
    world.config, world.eid = first, first_id
    assert world.status() == "open" and queries.ballot_count(world.state, first_id) == 0
    ballot = dict(cast_second.payload["ballot"])
    # as it is: it names the second election, where its key image is used
    rejected(world, cast_second, "already voted")
    # wrapped for the first election
    wrapped = Tx(CHAIN, schema.TX_BALLOT_CAST, {"ballot": ballot, "election_id": first_id.hex()})
    rejected(world, wrapped, "another election")
    # relabelled for the first election: the signature and the proofs are for the other id
    relabelled = Tx(
        CHAIN, schema.TX_BALLOT_CAST, {"ballot": {**ballot, "election_id": first_id.hex()}, "election_id": first_id.hex()}
    )
    rejected(world, relabelled, "does not verify")
    # the voter's own ballot for the first election is a different nullifier and is accepted
    assert world.voters[0].key_image(first_id) != world.voters[0].key_image(second_id)
    accepted(world, world.tx_ballot(0, (3, 2, 1, 0)))


def test_a_ballot_cannot_be_replayed_on_another_chain(ranked):
    """The same people run "the same" election on a second chain: its id differs, and that is enough."""
    world = ranked
    twin = World(label="findings-ranked", ring_size=2, chain=OTHER_CHAIN).setup().open()
    assert twin.config == dataclasses.replace(world.config, chain_id=OTHER_CHAIN)
    assert twin.eid != world.eid
    assert [v.public for v in twin.voters] == [v.public for v in world.voters]
    cast = world.cast
    ballot = dict(cast.payload["ballot"])
    with pytest.raises(ValidationError, match="chain"):
        twin.app.check_tx(cast)  # the envelope: it is for the other chain
    rewrapped = Tx(OTHER_CHAIN, schema.TX_BALLOT_CAST, {"ballot": ballot, "election_id": world.eid.hex()})
    rejected(twin, rewrapped, "unknown election")
    renamed = Tx(OTHER_CHAIN, schema.TX_BALLOT_CAST, {"ballot": ballot, "election_id": twin.eid.hex()})
    rejected(twin, renamed, "another election")
    for ring_index in (0, 1):
        relabelled = {**ballot, "election_id": twin.eid.hex(), "ring_index": ring_index}
        tx = Tx(OTHER_CHAIN, schema.TX_BALLOT_CAST, {"ballot": relabelled, "election_id": twin.eid.hex()})
        rejected(twin, tx, "does not verify")
    # an election cannot be created for another chain in the first place
    foreign = txs.election_create(world.config, twin.admin)
    with pytest.raises(ValidationError, match="chain"):
        twin.app.check_tx(foreign)
    moved = Tx(OTHER_CHAIN, schema.TX_ELECTION_CREATE, {"config": world.config.to_obj()})
    with pytest.raises(ValidationError, match="must be signed"):
        twin.app.check_tx(moved)
    # nothing stuck: the voter votes on the second chain with a ballot made for it
    assert twin.voters[0].key_image(twin.eid) != world.voters[0].key_image(world.eid)
    accepted(twin, twin.tx_ballot(0, (0, 1, 2, 3)))
    assert queries.ballot_count(twin.state, twin.eid) == 0


def test_replay_of_an_unsigned_ballot_is_decided_by_its_nullifier_not_its_bytes(ranked):
    world = ranked
    stored = queries.get_ballot(world.state, world.eid, 0)
    # byte for byte the accepted transaction
    replay = txs.ballot_cast(CHAIN, stored)
    assert replay.tx_id == world.cast.tx_id == queries.get_ballot_tx_id(world.state, world.eid, 0)
    rejected(world, replay, "already voted")
    # The check does not look at the bytes: without the image record the same bytes would be accepted again.
    state = copy_of(world)
    state.delete(schema.k_image(world.eid, stored.key_image.to_hex()))
    app_on(world, state).check_tx(replay)
    # and with only the image record (no ballot stored under it) a brand-new ballot of that key is refused
    state = copy_of(world)
    image = world.voters[4].key_image(world.eid)
    state.set(schema.k_image(world.eid, image.to_hex()), 99)
    with pytest.raises(ValidationError, match="already voted"):
        app_on(world, state).check_tx(world.tx_ballot(4, (2, 0, 1, 3)))
