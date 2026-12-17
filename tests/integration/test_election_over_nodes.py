"""A whole election on four validator nodes, through nothing but HTTP.

Four nodes of one chain run in this process on real loopback sockets.
Everything that happens to the election goes through ``medivote.client``
and ``medivote.election.actors`` against the nodes' HTTP ports: nothing
here calls into a node's chain application.  (The only direct uses of the
protocol code are the ballots a cheat builds by hand, which a real cheat
would build the same way, and the tally the result is compared with.)

The small run is in the default suite; the two full runs (one per ballot
mode, with every hostile case) are marked ``slow``.
"""
import contextlib
import io
import json

import pytest

from medivote.cli import main as cli_main
from medivote.client.http import TxRefused
from medivote.election import queries, schema, txs
from medivote.election.actors import Voter, verified_result
from medivote.errors import ValidationError
from medivote.protocol.dkg import TrusteeSession
from medivote.protocol.roll import assign_rings
from medivote.protocol.voter import VoterKey, cast_ballot

from ..unit.test_client_http import Net, key, scalar
from ..unit.test_election_actors import RANKINGS, Cast, read_session

NODES = 4


@pytest.fixture
def net(tmp_path):
    net = Net(tmp_path, n=NODES, label="four", interval_ms=100).start_all()
    try:
        yield net
        assert net.failures() == {}
    finally:
        net.close()


def command(*argv):
    """One ``medivote`` command in this process; its ``--json`` output, decoded."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert cli_main(list(argv)) == 0
    return json.loads(out.getvalue())


def settle(net):
    """Wait until every running node has the newest block any of them has."""
    net.wait_height(max(net.client(i).status().height for i in list(net.nodes)))


def spread(net):
    """Which node each actor talks to: everyone a different one, as far as four nodes go."""
    order = {"admin": 0, "registrar": 1, "reader": 2}

    def node_of(who):
        if who in order:
            wanted = order[who]
        else:
            wanted = int(who.rsplit("-", 1)[1]) + (1 if who.startswith("trustee") else 0)
        running = sorted(net.nodes)
        return running[wanted % len(running)]

    return node_of


def same_result_everywhere(net, cast, rankings):
    """Every node reports the same result (verified, and as its own view), equal to the direct tally."""
    settle(net)
    results = []
    for i in sorted(net.nodes):
        client = net.client(i)
        status, result, failure = verified_result(client, cast.eid)
        assert (status, failure) == ("tallied", None), f"node {i}"
        view = client.result(cast.eid).data
        assert view["status"] == "tallied" and view["result"] == result, f"node {i}"
        shown = command("election", "result", "--node", net.url(i), "--genesis", net.genesis_path, "--election", cast.eid.hex(), "--json")
        assert shown["result"] == result and shown["status"] == "tallied", f"node {i}"
        assert shown["winner"] == cast.config.candidates[result["winner"]]
        state = command("election", "status", "--node", net.url(i), "--genesis", net.genesis_path, "--election", cast.eid.hex(), "--json")
        assert state["status"] == "tallied" and state["ballots"] == len(rankings), f"node {i}"
        results.append(result)
    assert all(result == results[0] for result in results)
    result = results[0]
    assert result["ballots"] == len(rankings) and result["spoiled"] == 0 and result["counted"] == len(rankings)
    assert result["tally"] == cast.expected(rankings, result)
    assert result["winner"] == cast.expected(rankings, result)["winner"]
    return result


def run(net, tmp_path, *, label, mode, trustees, threshold, voters, hostile):
    cast = Cast(net, tmp_path, label=label, mode=mode, trustees=trustees, threshold=threshold, voters=voters, node_of=spread(net))
    eid, config = cast.eid, cast.config
    assert len(config.candidates) == 4
    assert cast.create().sent
    settle(net)

    # The ceremony.  Every step of every trustee is taken by a program started for that step,
    # from the encrypted file alone.
    if hostile:
        for i in range(1, trustees + 1):
            assert cast.trustee(i).step(eid).action == "dkg_precommit"
            settle(net)
        for i in range(1, trustees + 1):
            assert cast.trustee(i).step(eid).action == "dkg_commit"
            settle(net)
        # Half way: trustee 1 stops, and comes back talking to another node.
        before = cast.view().get(schema.k_dkg_commit(eid, 1))
        assert before == read_session(cast, 1).commitment.to_obj()
        restarted = cast.trustee(1, client=net.client(3))
        assert restarted.step(eid).action == "dkg_shares"
        settle(net)
        assert cast.view().get(schema.k_dkg_commit(eid, 1)) == before
        assert cast.view().get(schema.k_dkg_hash(eid, 1)) == read_session(cast, 1).commit_hash.hex()
    for _ in range(12):
        for i in range(1, trustees + 1):
            cast.trustee(i).run(eid)
            settle(net)
        if cast.meta()["dkg_complete"]:
            break
    assert cast.meta()["dkg_complete"]

    # The roll.
    registrar = cast.registrar()
    assert registrar.add(eid, cast.entries()).sent
    assert registrar.seal(eid, expected_count=voters).sent
    settle(net)

    outsider = VoterKey(scalar(label + "-outsider"))
    reader = cast.client()
    election_key = queries.get_election_key(reader.verified_view(), eid)
    roll = [key.public for key in cast.voter_keys]
    if hostile:
        # Before the rings exist: the voter's program will not build a ballot, and a ballot built
        # by hand (in a ring its maker chose) is refused by the chain.
        with pytest.raises(ValidationError, match="no rings yet"):
            cast.voter(0).cast(eid, RANKINGS[0])
        guessed = assign_rings(eid, roll, config.ring_size, seed=b"\x07" * 32)  # nobody knows the seed yet
        early = cast_ballot(config, election_key, guessed, cast.voter_keys[0], RANKINGS[0])
        with pytest.raises(TxRefused, match=r"the election is not open(?! at)"):
            net.client(1).submit(txs.ballot_cast(net.chain_id, early))

    # The ring seed, from `threshold` trustees.
    for i in range(1, threshold + 1):
        assert cast.trustee(i).step(eid).action == "ring_seed_share"
        settle(net)
    assert cast.meta()["ring_seed"] is not None
    rings = [list(queries.get_ring(reader.verified_view(), eid, i)) for i in range(queries.ring_count(reader.verified_view(), eid))]
    assert sorted(point.to_hex() for ring in rings for point in ring) == sorted(point.to_hex() for point in roll)

    if hostile:
        # Open or not, the rings exist now; before the opening time the chain still refuses.
        with pytest.raises(TxRefused, match="not open at this block time"):
            cast.voter(0).cast(eid, RANKINGS[0])
    cast.open()
    rankings = [RANKINGS[i % len(RANKINGS)] for i in range(voters)]
    first = voters // 2
    for i in range(first):  # voter i through node i (mod 4)
        assert cast.voter(i).cast(eid, rankings[i]).sent
    settle(net)

    if hostile:
        # A second ballot of the same voter: through the same node, through another node, by hand.
        assert not cast.voter(0).cast(eid, rankings[1]).sent
        assert not cast.voter(0, client=net.client(2)).cast(eid, rankings[1]).sent
        again = cast.voter(0).build_ballot(eid, rankings[1])
        for node in (0, 3):
            with pytest.raises(TxRefused, match="this key has already voted"):
                net.client(node).submit(txs.ballot_cast(net.chain_id, again))
        # Somebody who is not on the roll: no ring holds the key, and a ring forged to hold it is not the chain's.
        with pytest.raises(ValidationError, match="not on the voter roll"):
            Voter(net.client(1), outsider).cast(eid, RANKINGS[0])
        forged_rings = [list(ring) for ring in rings]
        forged_rings[0][0] = outsider.public
        forged = cast_ballot(config, election_key, forged_rings, outsider, RANKINGS[0])
        with pytest.raises(TxRefused, match="the ballot does not verify"):
            net.client(2).submit(txs.ballot_cast(net.chain_id, forged))
        settle(net)
        assert cast.meta()["ballots"] == first

        # One validator goes away in the middle of voting.  Three of four still commit.
        net.stop(3)
        height = net.client(0).status().height
        net.wait_height(height + 3)
    for i in range(first, voters):
        assert cast.voter(i).cast(eid, rankings[i]).sent
    settle(net)
    assert cast.meta()["ballots"] == voters

    # Closing is by block time; then `threshold` trustees decrypt (the last ones, for a change).
    cast.close()
    settle(net)
    with pytest.raises(TxRefused, match=r"the election is not open(?! at)"):
        net.client(0).submit(txs.ballot_cast(net.chain_id, cast_ballot(config, election_key, rings, cast.voter_keys[0], rankings[0])))
    deciders = list(range(trustees - threshold + 1, trustees + 1))
    for i in deciders:
        assert cast.trustee(i).decrypt(eid).sent
        settle(net)
    cast.wait_meta(lambda meta: meta["status"] == schema.STATUS_TALLIED)

    result = same_result_everywhere(net, cast, rankings)
    if hostile:
        # The node that was away comes back, catches up and says the same.
        net.start(3)
        net.wait_height(net.client(0).status().height, timeout=60.0)
        assert same_result_everywhere(net, cast, rankings) == result
        assert len(net.nodes) == NODES
    for i in range(voters):  # every voter finds the ballot and sees it counted, whichever node it asks
        check = cast.voter(i, client=net.client((i + 1) % len(net.nodes))).check(eid, expected=rankings[i])
        assert check.on_chain and check.included_in_result and check.ballots_in_result == voters
        assert check.matches is (True if mode == "encrypted_ranking" else None)
    assert not Voter(net.client(0), outsider).check(eid).on_chain
    return result


def test_a_small_election_over_four_nodes(net, tmp_path):
    run(net, tmp_path, label="small", mode="encrypted_ranking", trustees=2, threshold=2, voters=3, hostile=False)


def test_one_complaint_about_a_cheating_dealer_ends_the_election_on_all_four_nodes(net, tmp_path):
    """The path a cheating dealer forces: an honest trustee complains at one node, and the election fails at every node.

    Trustee 3 commits to one polynomial and deals shares of another (its
    three messages are built by hand, as a cheat would build them).  The two
    honest trustees are programs started for each step, each at its own node.
    """
    cast = Cast(net, tmp_path, label="plaint", trustees=3, threshold=2, voters=3, node_of=spread(net))
    eid, chain_id = cast.eid, net.chain_id
    assert cast.create().sent
    settle(net)
    transport = [trustee.transport_key for trustee in cast.config.trustees]
    committed = TrusteeSession(eid, 2, transport, 3, scalar("plaint-transport-3"))  # threshold 2, trustee 3
    dealt = TrusteeSession(eid, 2, transport, 3, scalar("plaint-transport-3"))  # another polynomial
    assert dealt.commitment.to_obj() != committed.commitment.to_obj()
    cheat, cheats_node = key("plaint-trustee-3"), net.client(0)
    rounds = (
        ("dkg_precommit", lambda: txs.dkg_precommit(chain_id, eid, committed.commit_hash, cheat)),
        ("dkg_commit", lambda: txs.dkg_commit(chain_id, eid, committed.commitment, committed.commit_salt, cheat)),
        ("dkg_shares", lambda: txs.dkg_shares(chain_id, eid, dealt.shares(), cheat)),
    )
    for action, by_hand in rounds:
        for i in (1, 2):
            step = cast.trustee(i).step(eid)
            assert step.action == action and step.sent, f"trustee {i}"
            settle(net)
        cheats_node.submit_and_wait(by_hand())  # the chain cannot see into sealed shares: it takes them
        settle(net)
    before = cast.meta()
    assert before["status"] == schema.STATUS_SETUP and not before["dkg_complete"] and before["failure"] is None

    # Trustee 1 opens what was dealt to it, finds trustee 3's share false, and says so: once, at its own node.
    step = cast.trustee(1).step(eid)
    assert step.action == "dkg_complaint" and step.sent and step.done and "trustee 3" in step.detail
    settle(net)
    records = []
    for i in sorted(net.nodes):
        status, result, failure = verified_result(net.client(i), eid)
        assert status == "failed" and result is None and isinstance(failure, dict), f"node {i}"
        assert (failure["complainer"], failure["dealer"]) == (1, 3), f"node {i}"
        where = ("--node", net.url(i), "--genesis", net.genesis_path, "--election", eid.hex())
        shown = command("election", "status", *where, "--json")
        assert shown["status"] == "failed" and shown["failure"] == failure, f"node {i}"
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            assert cli_main(["election", "result", *where]) == 1  # no result, and not a silent success
        assert out.getvalue() == "" and len(err.getvalue().splitlines()) == 1 and "failed" in err.getvalue(), f"node {i}"
        records.append(failure)
    assert all(record == records[0] for record in records)
    assert cast.view().get(schema.k_dkg_complaint(eid))["dealer"] == 3

    # Nothing goes on after that, whoever asks and at whichever node: no second complaint, no key, no roll, no ballot.
    for i in (1, 2):
        step = cast.trustee(i).step(eid)
        assert step.done and not step.sent and "failed" in step.detail, f"trustee {i}"
        assert cast.trustee(i).run(eid)[-1].done
    assert queries.get_election_key(cast.view(), eid) is None
    with pytest.raises(ValidationError, match="has failed"):
        cast.registrar().add(eid, cast.entries())
    with pytest.raises(ValidationError, match="has failed"):
        cast.voter(0).cast(eid, RANKINGS[0])
    with pytest.raises(TxRefused):  # and the chain says the same to a registrar who does not ask first
        net.client(3).submit_and_wait(txs.roll_add(chain_id, eid, cast.entries(), key("plaint-registrar")))
    settle(net)
    for i in sorted(net.nodes):
        meta = queries.get_meta(net.client(i).verified_view(), eid)
        assert meta["status"] == schema.STATUS_FAILED and meta["roll_count"] == 0 and meta["ballots"] == 0, f"node {i}"
        assert meta["failure"] == records[0] and meta["dkg_ready"] == 0, f"node {i}"


@pytest.mark.slow
def test_a_ranked_election_over_four_nodes_with_every_hostile_case(net, tmp_path):
    result = run(net, tmp_path, label="ranked", mode="encrypted_ranking", trustees=3, threshold=2, voters=6, hostile=True)
    assert result["rule"] == "condorcet_irv" and result["mode"] == "encrypted_ranking"


@pytest.mark.slow
def test_a_pairwise_election_over_four_nodes_with_every_hostile_case(net, tmp_path):
    result = run(net, tmp_path, label="pairs", mode="pairwise", trustees=3, threshold=2, voters=6, hostile=True)
    assert result["rule"] == "schulze" and result["mode"] == "pairwise"
