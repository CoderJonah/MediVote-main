"""The JSON-ready read-only views: what a node serves and a command line prints.

One election of each ballot mode is taken from creation to result, and the
views are checked against the typed getters, against the transactions that
were sent, and for being plain JSON at every stage.
"""

import json

import pytest

import medivote.election as election
from medivote.chain.state import State
from medivote.codec import canonical_bytes
from medivote.election import queries, schema, txs
from medivote.errors import ValidationError
from medivote.protocol import beacon
from medivote.protocol.decryption import DecryptionBatch, make_batch
from medivote.protocol.roll import assign_rings, roll_digest
from medivote.tally import pairwise_matrix, tally

from .test_election_setup import bad_share_world
from .test_election_support import CHAIN, World

RANKINGS = {
    "encrypted_ranking": [(0, 1, 2, 3), (1, 0, 2, 3), (1, 2), (2, 1, 0, 3), (1, 3, 0, 2)],
    "pairwise": [(0, 1, 2, 3), (1, 0, 2, 3), (1, 2, 3, 0), (2, 1, 0, 3), (1, 3, 0, 2)],
}
VIEWS = (
    "elections_json",
    "election_json",
    "ceremony_json",
    "roll_json",
    "ring_json",
    "ballots_json",
    "decryption_json",
    "decryption_positions_json",
    "result_json",
)


def plain(value):
    """``value`` if it is JSON-ready: canonical (so no floats), and unchanged by a JSON round trip."""
    canonical_bytes(value)
    assert json.loads(json.dumps(value)) == value
    return value


def every_view(world):
    """Every view of the world's election right now, each checked for being plain JSON."""
    view, eid, now = world.state, world.eid, world.now
    return {
        "elections": plain(election.elections_json(view, now)),
        "election": plain(election.election_json(view, eid, now)),
        "ceremony": plain(election.ceremony_json(view, eid)),
        "roll": plain(election.roll_json(view, eid)),
        "ballots": plain(election.ballots_json(view, eid)),
        "decryption": plain(election.decryption_json(view, eid)),
        "positions": plain(election.decryption_positions_json(view, eid)),
        "result": plain(election.result_json(view, eid)),
    }


def test_the_views_are_exported_from_the_package():
    for name in VIEWS + ("install", "end_block"):
        assert name in election.__all__ and callable(getattr(election, name))
    for name in ("queries", "schema", "txs"):
        assert name in election.__all__ and getattr(election, name).__name__ == "medivote.election." + name
    for name in VIEWS:
        assert getattr(election, name) is getattr(queries, name)
    assert sorted(election.__all__) == election.__all__ and len(set(election.__all__)) == len(election.__all__)


def test_unknown_election_and_bad_arguments():
    world = World(label="views-none")
    view, eid = world.state, world.eid
    assert election.elections_json(view, 0) == []
    assert election.election_json(view, eid, 0) is None
    assert election.ceremony_json(view, eid) is None
    assert election.roll_json(view, eid) is None
    assert election.ring_json(view, eid, 0) is None
    assert election.ballots_json(view, eid) is None
    assert election.decryption_json(view, eid) is None
    assert election.decryption_positions_json(view, eid) is None
    assert election.result_json(view, eid) is None
    assert queries.get_ballot_tx_id(view, eid, 0) is None
    for bad in (-1, True, "0", None, 1.5, 2**53):
        with pytest.raises(ValidationError):
            election.elections_json(view, bad)
        with pytest.raises(ValidationError):
            election.election_json(view, eid, bad)
    for start, limit in ((-1, 1), (0, 0), (0, queries.MAX_PAGE + 1), (True, 1), (0, True), ("0", 1), (0, None)):
        with pytest.raises(ValidationError):
            election.ballots_json(view, eid, start, limit)
        with pytest.raises(ValidationError):
            election.decryption_json(view, eid, start, limit)
        with pytest.raises(ValidationError):
            election.decryption_positions_json(view, eid, start, limit)
    for bad in (b"", b"\x00" * 31, "00" * 32, None):
        with pytest.raises(ValidationError):
            election.roll_json(view, bad)
    assert election.parse_election_id(eid.hex()) == eid
    assert election.roll_json(view, election.parse_election_id("00" * 32)) is None
    for bad in (eid, eid.hex().upper(), eid.hex()[:-1], eid.hex() + "0", "zz" * 32, "0x" + eid.hex()[2:], None, 5):
        with pytest.raises(ValidationError, match="64 lower-case hex digits"):
            election.parse_election_id(bad)


@pytest.mark.parametrize("mode", ["encrypted_ranking", "pairwise"])
def test_views_through_a_whole_election(mode):
    rankings = RANKINGS[mode]
    world = World(mode=mode, label="views-" + mode, ring_size=2)
    eid, config = world.eid, world.config

    # -- created ---------------------------------------------------------------
    world.create()
    seen = every_view(world)
    assert seen["elections"] == [
        {
            "ballot_count": 0,
            "ballot_mode": mode,
            "closes_at_ms": config.closes_at_ms,
            "created_height": 1,
            "election_id": eid.hex(),
            "opens_at_ms": config.opens_at_ms,
            "status": "setup",
            "stored_status": "setup",
            "tally_rule": config.tally_rule,
            "title": config.title,
        }
    ]
    info = seen["election"]
    assert info == queries.summary(world.state, eid, world.now)
    assert info["config"] == config.to_obj() and info["status"] == "setup" and info["election_key"] is None
    assert (info["created_height"], info["closed_height"], info["finished_height"]) == (1, None, None)
    assert (info["roll_digest"], info["ring_seed"], info["ring_seed_shares"], info["ceremony_hashes"]) == (None, None, 0, 0)
    assert info["deadline_blocks"] == {
        "ceremony": schema.CEREMONY_DEADLINE_BLOCKS,
        "decryption": schema.DECRYPTION_DEADLINE_BLOCKS,
        "ring_seed": schema.RING_SEED_DEADLINE_BLOCKS,
    }
    assert info["deadlines"] == {"ceremony": 1 + schema.CEREMONY_DEADLINE_BLOCKS, "decryption": None, "ring_seed": None}
    ceremony = seen["ceremony"]
    assert ceremony["hashes"] == 0 and ceremony["pending_election_key"] is None
    assert ceremony["share_proof_base"] == beacon.share_proof_base(eid).to_hex()
    assert ceremony["complete"] is False and ceremony["election_key"] is None and ceremony["threshold"] == 2
    assert [t["index"] for t in ceremony["trustees"]] == [1, 2, 3]
    for entry, trustee in zip(ceremony["trustees"], config.trustees):
        assert {k: entry[k] for k in ("name", "sign_key", "transport_key")} == trustee.to_obj()
        assert entry["commitment"] is None and entry["shares"] is None and entry["verification_key"] is None
        assert entry["ready"] is False and entry["ready_height"] is None
        assert entry["commitment_hash"] is None and entry["salt"] is None and entry["ready_proof"] is None
        assert entry["pending_verification_key"] is None
    assert seen["roll"] == {
        "count": 0,
        "digest": roll_digest([]).hex(),
        "election_id": eid.hex(),
        "keys": [],
        "ring_seed": None,
        "ring_seed_base": None,
        "ring_seed_height": None,
        "ring_seed_point": None,
        "ring_seed_shares": [],
        "ring_seed_used": [],
        "ring_size": 2,
        "ring_sizes": [],
        "rings": [],
        "sealed": False,
    }
    assert seen["ballots"]["ballots"] == [] and seen["ballots"]["count"] == 0
    assert seen["decryption"]["batches"] == [] and seen["positions"]["items"] == []
    assert seen["result"] == {
        "closed_height": None,
        "decryption_deadline_height": None,
        "election_id": eid.hex(),
        "failure": None,
        "finished_height": None,
        "result": None,
        "status": "setup",
    }

    # -- the key ceremony --------------------------------------------------------
    world.make_sessions()
    world.block([world.tx_precommit(1), world.tx_precommit(3)])
    ceremony = plain(election.ceremony_json(world.state, eid))
    assert ceremony["hashes"] == 2
    assert [t["commitment_hash"] for t in ceremony["trustees"]] == [
        world.sessions[0].commit_hash.hex(),
        None,
        world.sessions[2].commit_hash.hex(),
    ]
    assert election.election_json(world.state, eid, world.now)["ceremony_hashes"] == 2
    world.block([world.tx_precommit(2)])
    world.block([world.tx_commit(1), world.tx_commit(3)])
    ceremony = plain(election.ceremony_json(world.state, eid))
    assert [t["commitment"] is not None for t in ceremony["trustees"]] == [True, False, True]
    assert ceremony["trustees"][2]["commitment"] == world.sessions[2].commitment.to_obj()
    assert [t["salt"] for t in ceremony["trustees"]] == [
        world.sessions[0].commit_salt.hex(),
        None,
        world.sessions[2].commit_salt.hex(),
    ]
    assert (ceremony["commitments"], ceremony["shares"], ceremony["ready"]) == (2, 0, 0)
    assert ceremony["pending_election_key"] is None
    world.block([world.tx_commit(2)])
    ceremony = plain(election.ceremony_json(world.state, eid))
    pending = world.state.get(schema.k_dkg_keys(eid))
    assert ceremony["pending_election_key"] == pending["election_key"] and ceremony["election_key"] is None
    assert [t["pending_verification_key"] for t in ceremony["trustees"]] == pending["verification_keys"]
    world.block([world.tx_shares(i) for i in (1, 2, 3)])
    world.receive_all()
    world.block([world.tx_ready(2)])
    ceremony = plain(election.ceremony_json(world.state, eid))
    assert [t["shares"] for t in ceremony["trustees"]] == [s.shares().to_obj() for s in world.sessions]
    assert [t["ready"] for t in ceremony["trustees"]] == [False, True, False]
    assert ceremony["trustees"][1]["ready_height"] == world.app.height
    assert ceremony["trustees"][1]["ready_proof"] == world.state.get(schema.k_dkg_proof(eid, 2))
    assert beacon.verify_ready_proof(
        eid,
        [schema.point_from_hex(t["pending_verification_key"]) for t in ceremony["trustees"]],
        beacon.decode_partial(ceremony["trustees"][1]["ready_proof"]),
    )
    assert ceremony["trustees"][0]["ready_proof"] is None
    assert ceremony["complete"] is False and ceremony["election_key"] is None
    transcript = queries.get_dkg_transcript(world.state, eid)
    assert dict(transcript.hashes) == {i: world.sessions[i - 1].commit_hash for i in (1, 2, 3)}
    assert dict(transcript.salts) == {i: world.sessions[i - 1].commit_salt for i in (1, 2, 3)}
    assert [proof.index for proof in transcript.proofs] == [2]
    world.block([world.tx_ready(1), world.tx_ready(3)])
    ceremony = plain(election.ceremony_json(world.state, eid))
    key = queries.get_election_key(world.state, eid)
    assert ceremony["complete"] is True and ceremony["election_key"] == key.to_hex()
    assert [t["verification_key"] for t in ceremony["trustees"]] == [
        k.to_hex() for k in queries.get_verification_keys(world.state, eid)
    ]
    assert ceremony["complaint"] is None and ceremony["failure"] is None
    info = election.election_json(world.state, eid, world.now)
    assert info["ceremony_complete"] is True and info["deadlines"]["ceremony"] is None

    # -- the roll: the registrar seals from what roll_json says -----------------
    world.block([world.tx_roll_add(world.voters[:3])])
    world.block([world.tx_roll_add(world.voters[3:])])
    roll = plain(election.roll_json(world.state, eid))
    publics = [voter.public for voter in world.voters]
    assert roll["count"] == 5 and roll["sealed"] is False and roll["rings"] == [] and roll["ring_sizes"] == []
    assert roll["keys"] == sorted((p.to_hex() for p in publics), key=lambda text: text[2:])
    assert roll["digest"] == roll_digest(publics).hex()
    assert election.ring_json(world.state, eid, 0) is None
    world.block([txs.roll_seal(CHAIN, eid, bytes.fromhex(roll["digest"]), roll["count"], world.registrar)])
    sealed = plain(election.roll_json(world.state, eid))
    # sealed, and no rings yet: they wait for the trustees' ring seed
    assert sealed["sealed"] is True and sealed["digest"] == roll["digest"] and sealed["keys"] == roll["keys"]
    assert sealed["rings"] == [] and sealed["ring_sizes"] == [] and sealed["ring_seed"] is None
    base = beacon.ring_seed_base(eid, bytes.fromhex(roll["digest"]))
    assert sealed["ring_seed_base"] == base.to_hex() == queries.get_ring_seed_base(world.state, eid).to_hex()
    assert sealed["ring_seed_shares"] == [] and sealed["ring_seed_used"] == [] and sealed["ring_seed_point"] is None
    info = election.election_json(world.state, eid, world.now)
    assert info["status"] == "setup" and info["roll_digest"] == roll["digest"] and info["ring_seed"] is None
    assert info["deadlines"]["ring_seed"] == world.app.height + schema.RING_SEED_DEADLINE_BLOCKS
    assert election.ring_json(world.state, eid, 0) is None
    world.block([world.tx_seed_share(3)])
    partly = plain(election.roll_json(world.state, eid))
    assert partly["ring_seed"] is None and partly["rings"] == []
    assert partly["ring_seed_shares"] == [world.state.get(schema.k_seed_share(eid, 3))]
    assert [share.index for share in queries.get_ring_seed_shares(world.state, eid)] == [3]
    world.block([world.tx_seed_share(1)])
    sealed = plain(election.roll_json(world.state, eid))
    seed = world.expected_ring_seed()
    assert sealed["ring_seed"] == seed.hex() == queries.get_ring_seed(world.state, eid).hex()
    assert sealed["ring_seed_point"] == (base * world.joint_secret()).to_hex()
    assert sealed["ring_seed_used"] == [1, 3] and sealed["ring_seed_height"] == world.app.height
    assert [share["index"] for share in sealed["ring_seed_shares"]] == [1, 3]
    info = election.election_json(world.state, eid, world.now)
    assert info["ring_seed"] == seed.hex() and info["ring_seed_shares"] == 2 and info["deadlines"]["ring_seed"] is None
    expected_rings = assign_rings(eid, publics, 2, seed=seed)
    assert sealed["sealed"] is True and sealed["digest"] == roll["digest"] and sealed["keys"] == roll["keys"]
    assert sealed["rings"] == [[member.to_hex() for member in ring] for ring in expected_rings]
    assert sealed["ring_sizes"] == [2, 3] == [len(ring) for ring in sealed["rings"]]
    assert sorted(key for ring in sealed["rings"] for key in ring) == sorted(roll["keys"])  # every key in one ring
    assert world.meta()["roll_digest"] == roll["digest"]
    for index, ring in enumerate(sealed["rings"]):
        assert plain(election.ring_json(world.state, eid, index)) == {
            "election_id": eid.hex(),
            "index": index,
            "members": ring,
        }
    assert election.ring_json(world.state, eid, 2) is None and election.ring_json(world.state, eid, True) is None
    slim = plain(election.roll_json(world.state, eid, include_keys=False))
    assert slim["keys"] == [] and slim["rings"] == [] and slim["ring_sizes"] == [2, 3] and slim["digest"] == roll["digest"]
    assert election.election_json(world.state, eid, world.now)["status"] == "ready"

    # -- voting ------------------------------------------------------------------
    world.open()
    cast = [world.tx_ballot(i, ranking) for i, ranking in enumerate(rankings)]
    world.block(cast[:2])
    world.block(cast[2:])
    ballots = plain(election.ballots_json(world.state, eid))
    assert ballots["count"] == 5 and ballots["start"] == 0 and ballots["ballot_mode"] == mode
    assert ballots["digest"] == world.meta()["ballot_digest"]
    assert [b["index"] for b in ballots["ballots"]] == [0, 1, 2, 3, 4]
    assert [b["tx_id"] for b in ballots["ballots"]] == [tx.tx_id.hex() for tx in cast]
    assert [b["ballot"] for b in ballots["ballots"]] == [tx.to_obj()["payload"]["ballot"] for tx in cast]
    assert [b["key_image"] for b in ballots["ballots"]] == [v.key_image(eid).to_hex() for v in world.voters]
    for entry, stored in zip(ballots["ballots"], queries.iter_ballots(world.state, eid)):
        assert entry["ballot"] == stored.to_obj() and entry["ring_index"] == stored.ring_index
        assert sealed["rings"][entry["ring_index"]].count(world.voters[entry["index"]].public.to_hex()) == 1
        # the id is the id of the transaction a client would rebuild from the stored ballot
        assert txs.ballot_cast(CHAIN, stored).tx_id.hex() == entry["tx_id"]
        assert queries.get_ballot_tx_id(world.state, eid, entry["index"]).hex() == entry["tx_id"]
    assert queries.get_ballot_tx_id(world.state, eid, 5) is None
    page = election.ballots_json(world.state, eid, 3, 1)
    assert (page["start"], page["count"]) == (3, 5) and page["ballots"] == ballots["ballots"][3:4]
    assert election.ballots_json(world.state, eid, 4, 500)["ballots"] == ballots["ballots"][4:]
    assert election.ballots_json(world.state, eid, 5)["ballots"] == []
    assert election.elections_json(world.state, world.now)[0]["ballot_count"] == 5
    assert election.elections_json(world.state, world.now)[0]["status"] == "open"
    assert election.decryption_positions_json(world.state, eid)["positions"] == 0  # nothing is fixed before closing

    # -- closed: the bases, then the shares ----------------------------------------
    world.close()
    bases = queries.get_decryption_bases(world.state, eid)
    count = len(bases)
    assert count == (6 if mode == "encrypted_ranking" else 7)
    positions = plain(election.decryption_positions_json(world.state, eid))
    assert positions["positions"] == count and positions["first"] == 0 and positions["threshold"] == 2
    assert positions["items"] == [
        {"base": base.to_hex(), "combined": None, "opened": None, "position": k, "used": []}
        for k, base in enumerate(bases)
    ]
    assert election.decryption_positions_json(world.state, eid, 4, 1)["items"] == positions["items"][4:5]
    assert election.decryption_positions_json(world.state, eid, count)["items"] == []
    pending = plain(election.decryption_json(world.state, eid))
    assert (pending["status"], pending["positions"], pending["combined"], pending["batch_count"]) == ("closed", count, 0, 0)
    # a trustee makes its batch from nothing but the view
    share = world.sessions[2].final_share()
    listed = [schema.point_from_hex(item["base"]) for item in positions["items"]]
    batch = make_batch(eid, 3, share, 0, listed)
    world.block([txs.decrypt_share(CHAIN, eid, batch, world.trustee_keys[2])])
    half = plain(election.decryption_positions_json(world.state, eid))
    assert all(item["used"] == [0] and item["combined"] is None for item in half["items"])
    assert election.result_json(world.state, eid)["result"] is None
    assert election.result_json(world.state, eid)["status"] == "closed"
    world.block([world.tx_decrypt(1, 0, 2)])
    world.block([world.tx_decrypt(1, 2, count - 2)])

    # -- tallied ---------------------------------------------------------------------
    done = every_view(world)
    assert done["election"]["status"] == done["elections"][0]["status"] == "tallied"
    shares = done["decryption"]
    assert (shares["status"], shares["positions"], shares["combined"], shares["batch_count"]) == ("tallied", count, count, 3)
    typed = queries.get_decryption_batches(world.state, eid)
    assert [b["batch"] for b in shares["batches"]] == [item.to_obj() for item in typed]
    assert [(b["sequence"], b["trustee"], b["first_position"], b["count"]) for b in shares["batches"]] == [
        (0, 3, 0, count),
        (1, 1, 0, 2),
        (2, 1, 2, count - 2),
    ]
    assert [DecryptionBatch.from_obj(b["batch"]) for b in shares["batches"]] == list(typed)
    assert election.decryption_json(world.state, eid, 1, 1)["batches"] == shares["batches"][1:2]
    assert election.decryption_json(world.state, eid, 3)["batches"] == []
    secret = world.joint_secret((1, 3))
    items = done["positions"]["items"]
    assert [item["combined"] for item in items] == [(base * secret).to_hex() for base in bases]
    assert [item["used"] for item in items] == [[0, 1]] * 2 + [[0, 2]] * (count - 2)
    seed = election.tie_seed_from(eid, bases[0] * secret)
    if mode == "encrypted_ranking":
        assert [item["opened"] for item in items] == [None] + [list(r) for r in rankings]
        direct = tally(config.tally_rule, 4, rankings=rankings, tie_seed=seed)
    else:
        assert [item["opened"] for item in items] == [None] * count
        direct = tally(config.tally_rule, 4, pairwise=pairwise_matrix(rankings, 4), tie_seed=seed)
    outcome = done["result"]
    assert outcome["status"] == "tallied" and outcome["failure"] is None
    assert outcome["finished_height"] == world.app.height and outcome["closed_height"] == done["election"]["closed_height"]
    assert outcome["result"] == queries.get_result(world.state, eid) == done["election"]["result"]
    assert outcome["result"]["tally"] == direct.to_obj() and outcome["result"]["winner"] == direct.winner
    assert outcome["result"]["tie_seed"] == seed.hex()

    # the views read a plain State exactly as they read app.state, and change nothing
    root = world.app.state_root
    copy = State.from_snapshot(world.state.to_snapshot())
    assert election.election_json(copy, eid, world.now) == done["election"]
    assert election.ballots_json(copy, eid) == done["ballots"]
    assert election.roll_json(copy, eid) == done["roll"]
    assert copy.root() == root == world.app.state_root


def test_views_of_a_failed_election_and_of_several():
    world = World(label="views-failed").create()
    world.make_sessions()
    second = World(label="views-failed-2").config  # other trustees and registrar, same chain and admin
    world.block([txs.election_create(second, world.admin)])
    rows = election.elections_json(world.state, world.now)
    assert [row["election_id"] for row in rows] == [world.eid.hex(), second.election_id.hex()]  # oldest first
    assert [row["created_height"] for row in rows] == [1, 2]
    world.block(time_ms=world.config.opens_at_ms)
    rows = plain(election.elections_json(world.state, world.now))
    assert [row["status"] for row in rows] == ["failed", "failed"]
    outcome = plain(election.result_json(world.state, world.eid))
    assert outcome["status"] == "failed" and outcome["result"] is None
    assert outcome["failure"] == {"dkg_complete": False, "reason": "not_ready", "ring_seed": False, "roll_sealed": False}
    assert outcome["finished_height"] == world.app.height and outcome["closed_height"] is None
    info = plain(election.election_json(world.state, world.eid, world.now))
    assert info["failure"] == outcome["failure"] and info["status"] == info["stored_status"] == "failed"
    assert plain(election.ceremony_json(world.state, world.eid))["failure"] == outcome["failure"]


def test_ceremony_view_shows_the_complaint_that_aborted_it():
    world = bad_share_world("views-complaint")
    transcript = queries.get_dkg_transcript(world.state, world.eid)
    complaints = world.sessions[1].receive(transcript.commitments, transcript.shares)
    assert plain(election.ceremony_json(world.state, world.eid))["complaint"] is None
    world.block([txs.dkg_complaint(CHAIN, world.eid, complaints[0], world.trustee_keys[1])])
    ceremony = plain(election.ceremony_json(world.state, world.eid))
    assert ceremony["complaint"] == complaints[0].to_obj()
    assert ceremony["failure"] == {"complainer": 2, "dealer": 1, "reason": "dkg_complaint", "verdict": "dealer"}
    assert ceremony["complete"] is False and ceremony["election_key"] is None
    assert election.result_json(world.state, world.eid)["failure"] == ceremony["failure"]


def test_install_registers_every_type_and_one_hook():
    from medivote.chain.app import ChainApp

    world = World(label="views-install")
    app = ChainApp(world.genesis)
    assert app.tx_types == ()
    election.install(app)
    assert app.tx_types == tuple(sorted(schema.TX_TYPES)) and len(schema.TX_TYPES) == 11
    assert app._hooks == [election.end_block]
    with pytest.raises(ValidationError, match="already has a handler"):
        election.install(app)  # installing twice is a mistake the chain refuses
    # without install the chain knows no election transaction at all
    bare = ChainApp(world.genesis)
    with pytest.raises(ValidationError, match="unknown transaction type"):
        bare.check_tx(world.tx_create())
