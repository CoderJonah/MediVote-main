"""The whole life of an election on a bare ``ChainApp``, for both ballot modes.

Blocks are built and applied directly, with increasing times; no consensus is
involved.  Each test asserts that the result the chain stores equals
``tally()`` run directly on the plaintext rankings with the same seed, and
that the seed is the documented function of the election key.
"""

import pytest

from medivote.chain.app import ChainApp
from medivote.codec import canonical_bytes, tagged_hash
from medivote.crypto import dlog
from medivote.crypto.group import base_mul, hash_to_point
from medivote.election import decryption_positions_json, install, queries, schema, tie_break_base, tie_seed_from
from medivote.protocol.ballot import open_ranked_ballot, verify_ranked_ballot
from medivote.protocol.decryption import combine, verify_batch
from medivote.protocol.dkg import ceremony_result, verify_commitment_msg, verify_shares_msg
from medivote.protocol.pairwise import add_ballots, matrix_from_totals, verify_pairwise_ballot
from medivote.protocol.roll import assign_rings, roll_digest
from medivote.tally import pairwise_matrix, tally

from ..unit.test_election_support import World

RANKED = [(0, 1, 2, 3), (1, 0, 2, 3), (1, 2), (2, 1, 0, 3), (1, 3, 0, 2)]  # one truncated ballot
PAIRWISE = [(0, 1, 2, 3), (1, 0, 2, 3), (1, 2, 3, 0), (2, 1, 0, 3), (1, 3, 0, 2)]


def expected_seed(world):
    """The tie-break seed, recomputed from scratch: ballots -> digest -> base -> x * base."""
    digest = tagged_hash(schema.TAG_BALLOT_DIGEST, world.eid)
    for ballot in queries.iter_ballots(world.state, world.eid):
        digest = tagged_hash(schema.TAG_BALLOT_DIGEST, digest, canonical_bytes(ballot.to_obj()))
    base = hash_to_point(schema.TAG_TIE_BASE, world.eid, digest)
    assert base == tie_break_base(world.eid, digest)
    assert queries.get_decryption_bases(world.state, world.eid)[0] == base
    shared = base * world.joint_secret()
    seed = tagged_hash(schema.TAG_TIE_SEED, world.eid, shared.to_bytes())
    assert seed == tie_seed_from(world.eid, shared)
    return seed


@pytest.fixture(scope="module")
def ranked():
    world = World(mode="encrypted_ranking", label="flow-ranked")
    world.create()
    assert world.status() == "setup"
    world.run_dkg()
    assert world.status() == "setup"  # the roll is not sealed yet
    world.run_roll()
    assert world.status() == "ready"
    world.open()
    assert world.status() == "open"
    world.vote(RANKED)
    world.close()
    assert world.status() == "closed"
    world.decrypt((1, 2))
    return world


@pytest.fixture(scope="module")
def pairwise():
    world = World(mode="pairwise", rule="schulze", label="flow-pairwise")
    world.setup().open().vote(PAIRWISE).close()
    assert world.status() == "closed"
    world.decrypt((2, 3))
    return world


def test_ranked_election_is_tallied(ranked):
    world = ranked
    assert world.status() == "tallied"
    result = queries.get_result(world.state, world.eid)
    seed = expected_seed(world)
    assert result["tie_seed"] == seed.hex()
    direct = tally("condorcet_irv", 4, rankings=RANKED, tie_seed=seed)
    assert result["tally"] == direct.to_obj()
    assert result["winner"] == direct.winner == 1
    assert result["pairwise"] == [list(row) for row in direct.pairwise] == pairwise_matrix(RANKED, 4)
    assert result["condorcet_winner"] == direct.condorcet_winner
    assert result["irv_winner"] == direct.irv_winner
    assert result["winners_differ"] is False
    assert (result["ballots"], result["spoiled"], result["counted"]) == (5, 0, 5)
    assert (result["mode"], result["rule"]) == ("encrypted_ranking", "condorcet_irv")


def test_ranked_ballots_open_to_what_was_cast(ranked):
    """Independent of the chain's own opening: the stored ballots hold the rankings cast, in order."""
    world = ranked
    key = queries.get_election_key(world.state, world.eid)
    secret = world.joint_secret((1, 3))
    opened = [
        open_ranked_ballot(world.config, key, ballot, ballot.box.ephemeral * secret)
        for ballot in queries.iter_ballots(world.state, world.eid)
    ]
    assert opened == [tuple(r) for r in RANKED]
    assert queries.ballot_count(world.state, world.eid) == 5


def test_pairwise_election_is_tallied(pairwise):
    world = pairwise
    assert world.status() == "tallied"
    result = queries.get_result(world.state, world.eid)
    seed = expected_seed(world)
    assert result["tie_seed"] == seed.hex()
    matrix = pairwise_matrix(PAIRWISE, 4)
    assert result["pairwise"] == matrix
    from_matrix = tally("schulze", 4, pairwise=matrix, tie_seed=seed)
    assert result["tally"] == from_matrix.to_obj()
    from_rankings = tally("schulze", 4, rankings=PAIRWISE, tie_seed=seed)
    assert result["winner"] == from_rankings.winner == 1
    assert result["tally"]["ranking"] == list(from_rankings.ranking)
    assert result["condorcet_winner"] == from_rankings.condorcet_winner
    assert result["irv_winner"] is None  # no rankings are ever opened in this mode
    assert result["winners_differ"] is False
    assert (result["ballots"], result["spoiled"], result["counted"]) == (5, 0, 5)


@pytest.mark.parametrize("which", ["ranked", "pairwise"])
def test_summary_and_queries(which, request):
    world = request.getfixturevalue(which)
    view, eid = world.state, world.eid
    assert queries.list_elections(view) == (eid,)
    assert queries.get_config(view, eid) == world.config
    info = queries.summary(view, eid, world.now)
    canonical_bytes(info)  # JSON-ready
    assert info["status"] == info["stored_status"] == "tallied"
    assert info["config"] == world.config.to_obj()
    assert info["election_key"] == queries.get_election_key(view, eid).to_hex()
    assert info["ring_sizes"] == [5] and info["ballot_count"] == 5
    assert info["result"] == queries.get_result(view, eid)
    assert queries.ring_count(view, eid) == 1
    assert set(queries.get_ring(view, eid, 0)) == {voter.public for voter in world.voters}
    assert queries.get_ring(view, eid, 1) is None
    keys = queries.get_verification_keys(view, eid)
    assert list(keys) == [base_mul(session.final_share()) for session in world.sessions]
    for voter in world.voters:
        image = voter.key_image(eid)
        assert queries.key_image_used(view, eid, image)
        index = queries.ballot_index_of(view, eid, image)
        assert queries.get_ballot(view, eid, index).key_image == image
    assert not queries.key_image_used(view, eid, world.voters[0].key_image(bytes(32)))
    transcript = queries.get_dkg_transcript(view, eid)
    assert transcript.complete and transcript.ready == (1, 2, 3) and transcript.complaint is None
    assert len(transcript.commitments) == len(transcript.shares) == 3
    batches = queries.get_decryption_batches(view, eid)
    assert len(batches) == 2
    bases = queries.get_decryption_bases(view, eid)
    assert len(bases) == (6 if which == "ranked" else 7)
    assert queries.decryption_progress(view, eid) == (len(bases), len(bases))
    # nothing of the election is left for the end-of-block hook
    assert list(view.iter_prefix(schema.INDEX_ACTIVE)) == []


@pytest.mark.parametrize("which", ["ranked", "pairwise"])
def test_replaying_the_blocks_gives_the_same_state_root_at_every_height(which, request):
    world = request.getfixturevalue(which)
    first, second = ChainApp(world.genesis), ChainApp(world.genesis)
    install(first)
    install(second)
    for block in world.blocks:
        first.apply_block(block)
        second.apply_block(block)
        assert first.state_root == second.state_root == block.header.state_root
    assert first.state_root == world.app.state_root
    assert first.state.to_snapshot() == world.state.to_snapshot()


def audit(view, eid):
    """Recompute an election from what the queries return, trusting none of the chain's conclusions.

    Everything is checked again with the protocol's own functions: the key
    ceremony, the rings, every ballot, the nullifiers, the decryption bases,
    every share, the combination, the opening and the count.  Returns the
    recomputed ``(TallyResult, tie seed, combined points, spoiled count)``.
    """
    config = queries.get_config(view, eid)
    ranked_mode = config.ballot_mode == "encrypted_ranking"
    n, t, candidates = len(config.trustees), config.threshold, config.n_candidates
    # the key ceremony
    transcript = queries.get_dkg_transcript(view, eid)
    transport = [trustee.transport_key for trustee in config.trustees]
    assert [c.index for c in transcript.commitments] == list(range(1, n + 1))
    assert all(verify_commitment_msg(eid, t, n, commitment) for commitment in transcript.commitments)
    assert all(verify_shares_msg(eid, transport, shares) for shares in transcript.shares)
    key, verification = ceremony_result(t, n, transcript.commitments, election_id=eid)
    assert key == queries.get_election_key(view, eid)
    assert verification == queries.get_verification_keys(view, eid)
    # the roll and its rings
    roll = queries.get_roll(view, eid)
    assert len({point.to_hex()[2:] for point in roll}) == len(roll) == queries.roll_count(view, eid)
    assert roll_digest(roll).hex() == queries.get_meta(view, eid)["roll_digest"]
    rings = assign_rings(eid, roll, config.ring_size)
    assert rings == queries.get_rings(view, eid)
    # every ballot, and one ballot per key image
    ballots = list(queries.iter_ballots(view, eid))
    assert len(ballots) == queries.ballot_count(view, eid)
    images = set()
    digest = tagged_hash(schema.TAG_BALLOT_DIGEST, eid)
    for ballot in ballots:
        ring = rings[ballot.ring_index]
        if ranked_mode:
            assert verify_ranked_ballot(config, key, ring, ballot)
        else:
            assert verify_pairwise_ballot(config, key, ring, ballot)
        assert ballot.key_image not in images
        images.add(ballot.key_image)
        digest = tagged_hash(schema.TAG_BALLOT_DIGEST, digest, canonical_bytes(ballot.to_obj()))
    # the decryption bases
    bases = [hash_to_point(schema.TAG_TIE_BASE, eid, digest)]
    if ranked_mode:
        bases += [ballot.box.ephemeral for ballot in ballots]
    else:
        totals = add_ballots(config, ballots)
        bases += [total.a for total in totals]
    assert tuple(bases) == queries.get_decryption_bases(view, eid)
    # every share; the first `threshold` in chain order decide a position
    shares_at = [[] for _ in bases]
    for batch in queries.get_decryption_batches(view, eid):
        first, count = batch.first_position, len(batch.points)
        assert verify_batch(eid, verification[batch.trustee - 1], bases[first : first + count], batch)
        for offset, point in enumerate(batch.points):
            assert batch.trustee not in [trustee for trustee, _ in shares_at[first + offset]]
            shares_at[first + offset].append((batch.trustee, point))
    combined = []
    for shares in shares_at:
        assert len(shares) >= t
        combined.append(combine(t, {trustee: [point] for trustee, point in shares[:t]})[0])
    seed = tagged_hash(schema.TAG_TIE_SEED, eid, combined[0].to_bytes())
    # opening and counting
    if ranked_mode:
        opened = [open_ranked_ballot(config, key, ballot, shared) for ballot, shared in zip(ballots, combined[1:])]
        rankings = [ranking for ranking in opened if ranking is not None]
        return tally(config.tally_rule, candidates, rankings=rankings, tie_seed=seed), seed, combined, opened.count(None)
    values = [dlog.solve(total.b - shared, len(ballots)) for total, shared in zip(totals, combined[1:])]
    matrix = matrix_from_totals(candidates, values, len(ballots))
    return tally(config.tally_rule, candidates, pairwise=matrix, tie_seed=seed), seed, combined, 0


@pytest.mark.parametrize("which", ["ranked", "pairwise"])
def test_an_auditor_reaches_the_same_result_from_the_queries_alone(which, request):
    world = request.getfixturevalue(which)
    outcome, seed, combined, spoiled = audit(world.state, world.eid)
    result = queries.get_result(world.state, world.eid)
    assert result["tally"] == outcome.to_obj()
    assert result["winner"] == outcome.winner and result["tie_seed"] == seed.hex()
    assert result["pairwise"] == [list(row) for row in outcome.pairwise]
    assert result["spoiled"] == spoiled and result["ballots"] == queries.ballot_count(world.state, world.eid)
    positions = decryption_positions_json(world.state, world.eid)
    assert [item["combined"] for item in positions["items"]] == [point.to_hex() for point in combined]
    assert combined == [base * world.joint_secret() for base in queries.get_decryption_bases(world.state, world.eid)]


def test_unknown_election_queries():
    world = World(label="flow-unknown")
    view, eid = world.state, world.eid
    assert queries.list_elections(view) == ()
    assert queries.get_config(view, eid) is None
    assert queries.get_status(view, eid, 0) is None
    assert queries.get_election_key(view, eid) is None
    assert queries.get_verification_keys(view, eid) == ()
    assert queries.ring_count(view, eid) == 0 and queries.get_ring(view, eid, 0) is None
    assert queries.ballot_count(view, eid) == 0 and queries.get_ballot(view, eid, 0) is None
    assert list(queries.iter_ballots(view, eid)) == []
    assert queries.get_dkg_transcript(view, eid) is None
    assert queries.get_decryption_bases(view, eid) == ()
    assert queries.get_decryption_batches(view, eid) == ()
    assert queries.get_result(view, eid) is None and queries.summary(view, eid, 0) is None
