"""Closing, ``decrypt_share`` and the automatic tally at the end of a block."""

import copy
import dataclasses
import random

import pytest

from medivote.chain.app import BlockContext, ChainApp
from medivote.chain.state import State
from medivote.crypto import kem
from medivote.crypto import ring as lsag
from medivote.crypto.group import G, N, Point
from medivote.election import end_block, install, queries, schema, tie_seed_from, txs
from medivote.protocol import ballot as ranked_protocol
from medivote.protocol.ballot import RankedBallot, ballot_context, encode_ranking
from medivote.protocol.decryption import make_batch
from medivote.protocol.roll import ring_of
from medivote.protocol.voter import VoterKey
from medivote.tally import pairwise_matrix, tally

from .test_election_support import CHAIN, World, scalar
from .test_election_setup import accepted, other_config, rejected

RANKED = [(0, 1, 2, 3), (1, 0, 2, 3), (1, 2), (2, 1, 0, 3), (1, 3, 0, 2)]
COMPLETE = [(0, 1, 2, 3), (1, 0, 2, 3), (1, 2, 3, 0), (2, 1, 0, 3), (1, 3, 0, 2)]


def closed_world(label, rankings=RANKED, **kwargs):
    return World(label=label, **kwargs).setup().open().vote(rankings).close()


def seed_of(world, trustees=(1, 2)):
    base = queries.get_decryption_bases(world.state, world.eid)[0]
    return tie_seed_from(world.eid, base * world.joint_secret(trustees))


def batch_tx(world, i, first, count, share=None, signer=None, election_id=None, **changes):
    bases = queries.get_decryption_bases(world.state, world.eid)
    secret = world.sessions[i - 1].final_share() if share is None else share
    batch = make_batch(election_id or world.eid, i, secret, first, bases[first : first + count])
    if changes:
        batch = dataclasses.replace(batch, **changes)
    return txs.decrypt_share(CHAIN, world.eid, batch, signer or world.trustee_keys[i - 1])


@pytest.fixture(scope="module")
def closed():
    return closed_world("decrypt-closed")


@pytest.fixture(scope="module")
def tallied_pairwise():
    return closed_world("decrypt-pairwise", COMPLETE, mode="pairwise", rule="ranked_pairs").decrypt((1, 3))


# -- closing ---------------------------------------------------------------------------


def test_closing_fixes_the_decryption_bases(closed):
    world = closed
    meta = world.meta()
    assert meta["status"] == "closed" and meta["positions"] == 6 and meta["combined"] == 0
    assert meta["closed_height"] == world.app.height
    bases = queries.get_decryption_bases(world.state, world.eid)
    ballots = list(queries.iter_ballots(world.state, world.eid))
    assert list(bases[1:]) == [ballot.box.ephemeral for ballot in ballots]
    assert queries.decryption_progress(world.state, world.eid) == (0, 6)
    assert queries.get_result(world.state, world.eid) is None
    assert queries.get_decryption_batches(world.state, world.eid) == ()


def test_nothing_but_shares_is_accepted_once_closed(closed):
    world = closed
    late = World(label="decrypt-closed")  # the same keys, to cast one more ballot
    for tx in (world.tx_commit(1), world.tx_ready(1), world.tx_roll_seal(), world.tx_roll_add([VoterKey(scalar("x"))])):
        rejected(world, tx, "the election is closed")
    rejected(world, world.tx_create(), "must open after|already exists")
    stored = queries.get_ballot(world.state, world.eid, 0)
    rejected(world, txs.ballot_cast(CHAIN, stored), "the election is not open")
    assert late.eid == world.eid


def test_share_wrong_signer(closed):
    world = closed
    accepted(world, batch_tx(world, 1, 0, 6))
    for signer in (world.stranger, world.registrar, world.admin):
        rejected(world, batch_tx(world, 1, 0, 6, signer=signer), "not a trustee")
    rejected(world, batch_tx(world, 1, 0, 6, signer=world.trustee_keys[1]), "its own decryption shares")


def test_share_out_of_range(closed):
    world = closed
    bases = queries.get_decryption_bases(world.state, world.eid)
    share = world.sessions[0].final_share()
    for first, extra in ((5, [G]), (6, []), (0, [G]), (7, []), (2**40, [])):
        chosen = list(bases[first:]) + extra or [G]
        batch = make_batch(world.eid, 1, share, first, chosen)
        rejected(world, txs.decrypt_share(CHAIN, world.eid, batch, world.trustee_keys[0]), "positions the election does not have")


def test_share_with_a_bad_proof(closed):
    world = closed
    wrong_share = world.sessions[1].final_share()
    rejected(world, batch_tx(world, 1, 0, 6, share=wrong_share), "does not verify")
    rejected(world, batch_tx(world, 1, 0, 6, election_id=bytes(32)), "does not verify")
    rejected(world, batch_tx(world, 1, 0, 3, first_position=1), "does not verify")  # moved to another offset
    rejected(world, batch_tx(world, 1, 0, 3, first_position=3), "does not verify")
    good = batch_tx(world, 1, 0, 6).payload["batch"]
    points = list(good["points"])
    points[2], points[3] = points[3], points[2]
    from medivote.chain.tx import signed_tx

    swapped = {"batch": {**good, "points": points}, "election_id": world.eid.hex()}
    rejected(world, signed_tx(CHAIN, schema.TX_DECRYPT_SHARE, swapped, world.trustee_keys[0]), "does not verify")
    renamed = {"batch": {**good, "trustee": 2}, "election_id": world.eid.hex()}
    rejected(world, signed_tx(CHAIN, schema.TX_DECRYPT_SHARE, renamed, world.trustee_keys[1]), "does not verify")
    for payload in (
        {"batch": good},
        {"batch": {**good, "points": []}, "election_id": world.eid.hex()},
        {"batch": {**good, "trustee": True}, "election_id": world.eid.hex()},
        {"batch": {**good, "first_position": -1}, "election_id": world.eid.hex()},
        {"batch": good, "election_id": world.eid.hex(), "more": 1},
    ):
        rejected(world, signed_tx(CHAIN, schema.TX_DECRYPT_SHARE, payload, world.trustee_keys[0]), "malformed|must|between")


# -- shares arriving, and the tally ---------------------------------------------------------


def test_partial_batches_duplicates_and_a_result_that_never_changes():
    world = closed_world("decrypt-flow")
    first = batch_tx(world, 1, 0, 3)
    world.block([first])
    rejected(world, first, "already covered")  # the replay
    rejected(world, batch_tx(world, 1, 2, 4), "already covered")  # overlaps position 2
    rejected(world, batch_tx(world, 1, 0, 6), "already covered")
    world.block([batch_tx(world, 1, 3, 3)])
    assert world.status() == "closed" and queries.decryption_progress(world.state, world.eid) == (0, 6)
    assert queries.get_result(world.state, world.eid) is None
    world.block([batch_tx(world, 3, 0, 6)])
    assert world.status() == "tallied" and queries.decryption_progress(world.state, world.eid) == (6, 6)
    record = world.state.get(schema.k_dec(world.eid, 0))
    assert record["used"] == [[0, 2]] * 3 + [[1, 2]] * 3  # the first two batches, in chain order
    assert [batch.trustee for batch in queries.get_decryption_batches(world.state, world.eid)] == [1, 1, 3]
    seed = seed_of(world, (1, 3))
    result = queries.get_result(world.state, world.eid)
    assert result["tie_seed"] == seed.hex()
    assert result["tally"] == tally("condorcet_irv", 4, rankings=RANKED, tie_seed=seed).to_obj()
    assert world.meta()["finished_height"] == world.app.height

    # final: no share, ballot or setup transaction is accepted, and no later block changes anything
    for tx in (batch_tx(world, 2, 0, 6), first, world.tx_ready(1), world.tx_roll_seal()):
        rejected(world, tx, "the election is tallied|only while the election is closed")
    rejected(world, txs.ballot_cast(CHAIN, queries.get_ballot(world.state, world.eid, 0)), "not open")
    snapshot, root = world.state.to_snapshot(), world.app.state_root
    world.block()
    world.block(time_ms=world.now + 10**9)
    assert world.state.to_snapshot() == snapshot and world.app.state_root == root
    assert queries.get_result(world.state, world.eid) == result


def test_the_first_threshold_trustees_in_chain_order_decide():
    world = closed_world("decrypt-order")
    world.block([batch_tx(world, 3, 0, 6), batch_tx(world, 2, 0, 6), batch_tx(world, 1, 0, 6)])
    assert world.status() == "tallied"
    assert world.state.get(schema.k_dec(world.eid, 0))["used"] == [[0, 1]] * 6  # trustee 1 came too late
    assert world.meta()["batches"] == 3
    seed = seed_of(world)
    result = queries.get_result(world.state, world.eid)
    assert result["tie_seed"] == seed.hex()
    assert result["tally"] == tally("condorcet_irv", 4, rankings=RANKED, tie_seed=seed).to_obj()


def test_one_share_is_not_enough(closed):
    world = World(label="decrypt-single").setup().open().vote(RANKED[:2] + [(), (3,), (2, 0)]).close()
    world.block([batch_tx(world, 2, 0, 6)])
    world.block()
    assert world.status() == "closed" and queries.decryption_progress(world.state, world.eid) == (0, 6)
    assert world.state.get(schema.k_dec(world.eid, 0))["combined"] == [None] * 6
    world.block([batch_tx(world, 1, 0, 6)])
    assert world.status() == "tallied"
    result = queries.get_result(world.state, world.eid)
    rankings = RANKED[:2] + [(), (3,), (2, 0)]
    assert result["tally"] == tally("condorcet_irv", 4, rankings=rankings, tie_seed=seed_of(world)).to_obj()
    assert result["spoiled"] == 0 and result["ballots"] == 5  # a blank ballot is not a spoiled one


def spoiled_ballot(world, voter, plaintext):
    """A ballot that verifies but whose box holds ``plaintext`` instead of an acceptable ranking."""
    key = queries.get_election_key(world.state, world.eid)
    rings = queries.get_rings(world.state, world.eid)
    index = ring_of(rings, voter.public)
    image = lsag.key_image(voter.secret, world.eid)
    box = kem.seal(key, plaintext, ballot_context(world.eid, image))
    digest = ranked_protocol._signing_digest(world.eid, index, box)
    return RankedBallot(world.eid, index, box, lsag.sign(digest, rings[index], voter.secret, world.eid))


def test_spoiled_ballots_are_counted_as_spoiled():
    world = World(label="decrypt-spoiled", allow_truncation=False, rule="irv").setup().open()
    good = COMPLETE[:3]
    truncated = spoiled_ballot(world, world.voters[3], encode_ranking((2, 0), 4))  # truncation is not allowed here
    garbage = spoiled_ballot(world, world.voters[4], bytes([7, 7, 7, 7, 7, 7]))
    world.block(
        [world.tx_ballot(i, r) for i, r in enumerate(good)] + [txs.ballot_cast(CHAIN, truncated), txs.ballot_cast(CHAIN, garbage)]
    )
    world.close().decrypt((1, 2))
    assert world.status() == "tallied"
    result = queries.get_result(world.state, world.eid)
    assert (result["ballots"], result["spoiled"], result["counted"]) == (5, 2, 3)
    assert result["tally"] == tally("irv", 4, rankings=good, tie_seed=seed_of(world)).to_obj()
    assert world.state.get(schema.k_dec(world.eid, 0))["opened"][4:] == [False, False]


def test_election_without_ballots_finishes_at_once():
    world = World(label="decrypt-empty").setup().open().close()
    assert world.status() == "tallied"
    result = queries.get_result(world.state, world.eid)
    assert result["winner"] is None and result["tally"] is None and result["tie_seed"] is None
    assert result["ballots"] == 0 and result["note"] == "no ballots were cast"
    assert result["pairwise"] == [[0] * 4 for _ in range(4)]
    assert queries.get_decryption_bases(world.state, world.eid) == ()
    assert not world.state.has(schema.k_active(world.eid))
    batch = make_batch(world.eid, 1, world.sessions[0].final_share(), 0, [G])
    rejected(world, txs.decrypt_share(CHAIN, world.eid, batch, world.trustee_keys[0]), "only while the election is closed")


def test_a_block_that_jumps_past_the_whole_window_closes_a_ready_election():
    world = World(label="decrypt-jump").setup()
    world.block(time_ms=world.config.closes_at_ms + 5)
    assert world.status() == "tallied" and queries.get_result(world.state, world.eid)["ballots"] == 0


@pytest.mark.parametrize("mode, rule, rankings", [("encrypted_ranking", "condorcet_irv", RANKED), ("pairwise", "borda", COMPLETE)])
def test_batches_across_chunk_boundaries(monkeypatch, mode, rule, rankings):
    monkeypatch.setattr(schema, "CHUNK", 4)
    world = closed_world("decrypt-chunks-" + mode, rankings, mode=mode, rule=rule)
    positions = world.meta()["positions"]
    assert positions == (6 if mode == "encrypted_ranking" else 7)
    assert len(queries.get_decryption_bases(world.state, world.eid)) == positions
    world.block([batch_tx(world, 1, 0, positions)])  # one batch over both chunks
    world.block([batch_tx(world, 2, 1, 4)])  # across the boundary
    assert world.state.get(schema.k_cover(world.eid, 2, 0)) == "0111"
    assert world.state.get(schema.k_cover(world.eid, 2, 1)) == "1" + "0" * (positions - 5)
    rejected(world, batch_tx(world, 2, 3, 3), "already covered")
    rejected(world, batch_tx(world, 2, 4, 1), "already covered")
    assert queries.decryption_progress(world.state, world.eid) == (4, positions)
    world.block([batch_tx(world, 2, 5, positions - 5), batch_tx(world, 2, 0, 1)])
    assert world.status() == "tallied"
    seed = seed_of(world)
    result = queries.get_result(world.state, world.eid)
    assert result["tie_seed"] == seed.hex()
    if mode == "encrypted_ranking":
        assert result["tally"] == tally(rule, 4, rankings=rankings, tie_seed=seed).to_obj()
    else:
        assert result["tally"] == tally(rule, 4, pairwise=pairwise_matrix(rankings, 4), tie_seed=seed).to_obj()


@pytest.mark.parametrize("n_trustees, threshold", [(1, 1), (3, 3), (4, 3)])
def test_other_thresholds(n_trustees, threshold):
    world = closed_world(f"decrypt-{threshold}-of-{n_trustees}", n_trustees=n_trustees, threshold=threshold)
    trustees = tuple(range(n_trustees, n_trustees - threshold, -1))  # the highest indices, highest first
    for i in trustees:
        assert world.status() == "closed" and queries.get_result(world.state, world.eid) is None
        world.block([world.tx_decrypt(i)])
    assert world.status() == "tallied"
    assert world.state.get(schema.k_dec(world.eid, 0))["used"] == [list(range(threshold))] * 6
    seed = seed_of(world, trustees)
    result = queries.get_result(world.state, world.eid)
    assert result["tie_seed"] == seed.hex()
    assert result["tally"] == tally("condorcet_irv", 4, rankings=RANKED, tie_seed=seed).to_obj()
    assert len(queries.get_verification_keys(world.state, world.eid)) == n_trustees


def test_an_election_of_blank_ballots_is_tallied_without_a_winner():
    blank = [(), (), (), (), ()]
    world = closed_world("decrypt-blank", blank).decrypt((1, 2))
    assert world.status() == "tallied"
    result = queries.get_result(world.state, world.eid)
    assert result["winner"] is None and result["condorcet_winner"] is None and result["irv_winner"] is None
    assert (result["ballots"], result["spoiled"], result["counted"]) == (5, 0, 5)
    assert result["tie_seed"] == seed_of(world).hex() and result["note"] is None
    assert result["tally"] == tally("condorcet_irv", 4, rankings=blank, tie_seed=seed_of(world)).to_obj()


def branch(world):
    """An independent copy of ``world`` at its current block: same keys, its own chain from here on."""
    twin = copy.copy(world)
    twin.app = ChainApp(
        world.genesis,
        State.from_snapshot(world.state.to_snapshot()),
        world.app.height,
        world.app.last_time_ms,
        last_block_hash=world.app.last_block_hash,
    )
    install(twin.app)
    twin.blocks = list(world.blocks)
    return twin


@pytest.mark.parametrize("mode, rankings", [("encrypted_ranking", RANKED), ("pairwise", COMPLETE)])
def test_the_result_does_not_depend_on_who_decrypts_or_in_what_order(mode, rankings):
    """Random splits, orders and block groupings of the trustees' batches: one result, always."""
    base = closed_world("decrypt-random-" + mode, rankings, mode=mode)
    positions = base.meta()["positions"]
    bases = queries.get_decryption_bases(base.state, base.eid)
    expected = [(point * base.joint_secret()).to_hex() for point in bases]
    seed = tie_seed_from(base.eid, bases[0] * base.joint_secret())
    if mode == "encrypted_ranking":
        direct = tally(base.config.tally_rule, 4, rankings=rankings, tie_seed=seed)
    else:
        direct = tally(base.config.tally_rule, 4, pairwise=pairwise_matrix(rankings, 4), tie_seed=seed)
    results = []
    for run in range(6):
        rng = random.Random(1000 + run)  # test schedule only
        world = branch(base)
        pending = []
        for trustee in (1, 2, 3):
            cuts = sorted(rng.sample(range(1, positions), rng.randint(0, 3)))
            edges = [0, *cuts, positions]
            pending += [(trustee, low, high - low) for low, high in zip(edges, edges[1:])]
        rng.shuffle(pending)
        accepted_order = []
        while pending and world.status() == "closed":
            group = [pending.pop() for _ in range(min(len(pending), rng.randint(1, 3)))]
            block = world.block([batch_tx(world, i, first, count) for i, first, count in group])
            assert len(block.txs) == len(group)
            accepted_order += group
        assert world.status() == "tallied"
        # the chain used, for every position, the first two batches that covered it
        used = [[] for _ in range(positions)]
        for sequence, (_, first, count) in enumerate(accepted_order):
            for position in range(first, first + count):
                if len(used[position]) < 2:
                    used[position].append(sequence)
        record = world.state.get(schema.k_dec(world.eid, 0))
        assert record["used"] == used and record["combined"] == expected
        results.append(queries.get_result(world.state, world.eid))
        assert world.app.state_root != base.app.state_root
    assert all(result == results[0] for result in results)
    assert results[0]["tally"] == direct.to_obj() and results[0]["tie_seed"] == seed.hex()
    assert base.status() == "closed"  # the copies were independent


def test_two_elections_do_not_disturb_each_other():
    world = World(label="decrypt-two").create()
    second = other_config(world)
    world.block([txs.election_create(second, world.admin)])
    world.run_dkg().run_roll().open()  # the second election's trustees never show up
    assert queries.get_status(world.state, second.election_id, world.now) == "failed"
    assert world.status() == "open"
    world.vote(RANKED).close().decrypt((1, 2))
    assert world.status() == "tallied"
    assert queries.get_result(world.state, second.election_id) is None
    assert queries.list_elections(world.state) == tuple(sorted((world.eid, second.election_id)))


# -- the hook on states the handlers would never write ---------------------------------------


def reopened(world):
    """A private copy of a tallied world's state, put back to "closed, every position combined"."""
    state = State.from_snapshot(world.state.to_snapshot())
    meta = state.get(schema.k_meta(world.eid))
    meta["status"], meta["finished_height"] = "closed", None
    state.set(schema.k_meta(world.eid), meta)
    state.delete(schema.k_result(world.eid))
    state.set(schema.k_active(world.eid), 1)
    return state, BlockContext(world.genesis, world.app.height + 1, world.now + 1000, world.validator.public_key)


def test_pairwise_result_and_the_hook_is_repeatable(tallied_pairwise):
    world = tallied_pairwise
    result = queries.get_result(world.state, world.eid)
    seed = seed_of(world, (1, 3))
    assert result["tally"] == tally("ranked_pairs", 4, pairwise=pairwise_matrix(COMPLETE, 4), tie_seed=seed).to_obj()
    state, ctx = reopened(world)
    end_block(state, ctx)
    assert queries.get_result(state, world.eid) == result
    assert queries.get_meta(state, world.eid)["status"] == "tallied"


def test_totals_that_do_not_decode_fail_the_election_without_raising(tallied_pairwise):
    world = tallied_pairwise
    state, ctx = reopened(world)
    totals = state.get(schema.k_totals(world.eid))
    totals[0]["b"] = (Point.from_hex(totals[0]["b"]) + G * 100).to_hex()  # "105 of 5 ballots prefer 0 to 1"
    state.set(schema.k_totals(world.eid), totals)
    end_block(state, ctx)
    meta = queries.get_meta(state, world.eid)
    assert meta["status"] == "failed" and meta["failure"]["reason"] == "tally_failed"
    assert meta["finished_height"] == ctx.height
    assert queries.get_result(state, world.eid) is None
    assert not state.has(schema.k_active(world.eid))
    root = state.root()
    end_block(state, ctx)  # and it stays that way
    assert state.root() == root


def test_inconsistent_pairwise_totals_fail_the_election(tallied_pairwise):
    world = tallied_pairwise
    state, ctx = reopened(world)
    meta = state.get(schema.k_meta(world.eid))
    meta["ballots"] = 2  # fewer ballots than the totals count
    state.set(schema.k_meta(world.eid), meta)
    end_block(state, ctx)
    assert queries.get_meta(state, world.eid)["failure"]["reason"] == "tally_failed"


def test_hook_survives_a_corrupt_state(tallied_pairwise):
    world = tallied_pairwise
    state, ctx = reopened(world)
    state.delete(schema.k_config(world.eid))
    state.set(schema.INDEX_ACTIVE + "not-hex", 1)
    end_block(state, ctx)
    meta = state.get(schema.k_meta(world.eid))
    assert meta["status"] == "failed" and meta["failure"] == {"detail": "ValidationError", "reason": "internal_error"}
    state, ctx = reopened(world)
    record = state.get(schema.k_dec(world.eid, 0))
    record["combined"][3] = None
    state.set(schema.k_dec(world.eid, 0), record)
    end_block(state, ctx)
    assert state.get(schema.k_meta(world.eid))["failure"]["reason"] == "tally_failed"
