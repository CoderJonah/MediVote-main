"""Round 4: the ways an insider could tilt an election or unmask voters, closed.

Each test fails if the fix it names is taken out of the handlers:

A. the rings come from a seed the trustees produce together after the roll is
   sealed (nobody chooses who hides among whom); no ballot before the rings;
B. commit, then reveal, in the key ceremony (the last dealer cannot answer the
   others' commitments);
D. ``dkg_ready`` carries a proof that the trustee holds its share;
E. the decryption shares are combined by ``decryption.combine_batches``, which
   verifies each batch against the bases being tallied;
F. deadlines: a ceremony, a ring seed or a decryption that never finishes fails
   the election and frees its slot.

(C, ``ceremony_result`` without an election id, is a library matter: see
tests/unit/test_review_trustee.py and tests/unit/test_protocol_dkg.py.)
"""

import dataclasses

import pytest

from medivote.chain.app import ChainApp
from medivote.chain.state import State
from medivote.chain.tx import signed_tx
from medivote.crypto.group import G, N
from medivote.crypto.sigma import SigmaProof
from medivote.election import handlers, install, queries, schema, txs
from medivote.errors import CryptoError, ValidationError
from medivote.protocol import beacon, decryption
from medivote.protocol.dkg import TrusteeSession, ceremony_result, verify_commitment_msg
from medivote.protocol.roll import assign_rings, roll_digest
from medivote.protocol.voter import cast_ballot

from .test_election_setup import accepted, other_config, rejected
from .test_election_support import CHAIN, World, scalar

RANKING = (0, 1, 2, 3)


def sealed_world(label, **kwargs):
    """A complete ceremony and a sealed roll of twelve keys in rings of three; no ring seed yet."""
    kwargs.setdefault("n_voters", 12)
    kwargs.setdefault("ring_size", 3)
    return World(label=label, **kwargs).create().run_dkg().run_roll(seed=False)


@pytest.fixture(scope="module")
def sealed():
    return sealed_world("hard-sealed")


def digest_of(world):
    return bytes.fromhex(world.meta()["roll_digest"])


def app_on(world, state):
    """A second application whose committed state is ``state`` (a private copy somebody changed)."""
    app = ChainApp(world.genesis, state, world.app.height, world.app.last_time_ms)
    install(app)
    return app


def copy_of(world):
    return State.from_snapshot(world.state.to_snapshot())


# -- A. the ring seed ------------------------------------------------------------------------


def test_the_rings_come_from_a_seed_the_trustees_make_after_the_seal():
    world = sealed_world("hard-seed")
    eid, roll = world.eid, queries.get_roll(world.state, world.eid)
    digest = digest_of(world)
    assert digest == roll_digest(roll) == queries.get_roll_digest(world.state, eid)
    base = beacon.ring_seed_base(eid, digest)
    assert queries.get_ring_seed_base(world.state, eid) == base
    meta = world.meta()
    assert meta["ring_seed"] is None and meta["ring_count"] == 0 and meta["ring_seed_shares"] == 0
    assert meta["seed_start_height"] == world.app.height  # the seal came after the ceremony
    assert queries.get_rings(world.state, eid) == () and queries.get_ring_seed(world.state, eid) is None
    assert world.status() == "setup"  # sealed and keyed, and still not ready: there are no rings

    # one part is not the seed (threshold 2)
    world.block([world.tx_seed_share(3)])
    meta = world.meta()
    assert meta["ring_seed"] is None and meta["ring_seed_shares"] == 1 and meta["ring_count"] == 0
    assert queries.get_rings(world.state, eid) == () and world.status() == "setup"
    assert not world.state.has(schema.k_seed(eid))
    rejected(world, world.tx_seed_share(3), "already published its part")  # the replay

    world.block([world.tx_seed_share(2)])
    seed = queries.get_ring_seed(world.state, eid)
    shared = base * world.joint_secret((2, 3))
    assert seed == beacon.ring_seed_from(eid, shared) == bytes.fromhex(world.meta()["ring_seed"])
    # one point, whoever takes part: every pair of trustees would have made this seed
    assert seed == world.expected_ring_seed((1, 2)) == world.expected_ring_seed((1, 3)) == world.expected_ring_seed((2, 3))
    assert world.state.get(schema.k_seed(eid)) == {
        "base": base.to_hex(),
        "height": world.app.height,
        "point": shared.to_hex(),
        "seed": seed.hex(),
        "used": [2, 3],
    }
    # the rings are the seeded assignment, and not the one anybody could have computed before
    rings = queries.get_rings(world.state, eid)
    assert rings == assign_rings(eid, roll, 3, seed=seed)
    assert rings != assign_rings(eid, roll, 3)
    assert queries.ring_sizes(world.state, eid) == (3, 3, 3, 3) and world.meta()["ring_count"] == 4
    assert sorted(key.to_hex() for ring in rings for key in ring) == sorted(key.to_hex() for key in roll)
    assert world.status() == "ready"
    # fixed: no further part is taken, and the seed cannot be made again
    rejected(world, world.tx_seed_share(1), "the ring seed already exists")
    root = world.app.state_root
    world.block()
    assert world.app.state_root == root


def test_ring_seed_share_rejections(sealed):
    world = sealed
    eid, digest = world.eid, digest_of(world)
    share = world.sessions[0].final_share()
    good = world.sessions[0].ring_seed_share(digest)
    accepted(world, world.tx_seed_share(1))
    for signer in (world.stranger, world.registrar, world.admin):
        rejected(world, world.tx_seed_share(1, signer=signer), "not a trustee")
    rejected(world, world.tx_seed_share(1, signer=world.trustee_keys[1]), "its own part")
    bad = {
        "another share": beacon.ring_seed_share(eid, digest, 1, scalar("not-the-share")),
        "another roll": world.sessions[0].ring_seed_share(bytes(32)),
        "another election": beacon.ring_seed_share(bytes(32), digest, 1, share),
        "the proof of dkg_ready": world.sessions[0].ready_proof(),
        "a decryption share of another base": dataclasses.replace(good, point=G * share),
        "another point": dataclasses.replace(good, point=good.point + good.point),
        "another proof": dataclasses.replace(good, proof=SigmaProof(good.proof.c, (good.proof.s + 1) % N)),
    }
    for name, partial in bad.items():
        rejected(world, world.tx_seed_share(1, partial=partial), "does not verify")
    # trustee 2's valid part under trustee 1's index: the proof is bound to the index
    relabelled = dataclasses.replace(world.sessions[1].ring_seed_share(digest), index=1)
    rejected(world, world.tx_seed_share(1, partial=relabelled), "does not verify")
    obj = good.to_obj()
    for payload in (
        {"partial": obj},
        {"election_id": eid.hex()},
        {"election_id": eid.hex(), "partial": obj, "more": 1},
        {"election_id": eid.hex(), "partial": {**obj, "index": True}},
        {"election_id": eid.hex(), "partial": {**obj, "index": 0}},
        {"election_id": eid.hex(), "partial": {**obj, "index": 4}},
        {"election_id": eid.hex(), "partial": {**obj, "point": "00"}},
        {"election_id": eid.hex(), "partial": {**obj, "proof": {}}},
        {"election_id": eid.hex(), "partial": {**obj, "extra": 1}},
        {"election_id": eid.hex(), "partial": [obj]},
        {"election_id": eid.hex(), "partial": None},
    ):
        rejected(world, signed_tx(CHAIN, schema.TX_RING_SEED_SHARE, payload, world.trustee_keys[0]), None)
    # the setup phase ends at the opening time for the seed as for everything else
    opens = world.config.opens_at_ms
    accepted(world, world.tx_seed_share(1), time_ms=opens - 1)
    rejected(world, world.tx_seed_share(1), "setup phase ended", time_ms=opens)


def test_no_part_of_the_seed_before_the_roll_is_sealed_and_the_ceremony_complete():
    # ceremony complete, roll open: the base does not exist yet
    world = World(label="hard-seed-early").create().run_dkg()
    world.block([world.tx_roll_add()])
    early = world.sessions[0].ring_seed_share(roll_digest(queries.get_roll(world.state, world.eid)))
    rejected(world, world.tx_seed_share(1, partial=early), "complete key ceremony and a sealed roll")
    assert queries.get_ring_seed_base(world.state, world.eid) is None
    world.block([world.tx_roll_seal()])
    assert world.meta()["seed_start_height"] == world.app.height
    accepted(world, world.tx_seed_share(1, partial=early))
    # roll sealed, ceremony not complete: there are no shares to make it with
    other = World(label="hard-seed-early-2").create().precommit()
    other.block([other.tx_roll_add()])
    other.block([other.tx_roll_seal()])
    assert other.meta()["roll_sealed"] and other.meta()["seed_start_height"] is None
    guess = beacon.ring_seed_share(other.eid, digest_of(other), 1, scalar("guess"))
    rejected(other, other.tx_seed_share(1, partial=guess), "complete key ceremony and a sealed roll")
    # the clock of the seed starts when the later of the two is done
    other.block([other.tx_commit(i) for i in (1, 2, 3)])
    other.block([other.tx_shares(i) for i in (1, 2, 3)])
    other.receive_all()
    other.block([other.tx_ready(i) for i in (1, 2, 3)])
    assert other.meta()["seed_start_height"] == other.app.height
    other.run_seed((1, 3))
    assert queries.get_ring_seed(other.state, other.eid) == other.expected_ring_seed()


def test_the_registrar_cannot_steer_the_rings_by_what_is_on_the_roll():
    """Two rolls that differ in one key give unrelated ring seeds, and neither seed can be
    computed by the registrar: it is ``x * base`` for the election secret ``x``."""
    world = sealed_world("hard-steer")
    eid, digest = world.eid, digest_of(world)
    roll = list(queries.get_roll(world.state, eid))
    other_digest = roll_digest(roll[:-1])
    assert beacon.ring_seed_base(eid, digest) != beacon.ring_seed_base(eid, other_digest)
    x = world.joint_secret()
    seeds = {
        beacon.ring_seed_from(eid, beacon.ring_seed_base(eid, d) * x) for d in (digest, other_digest, bytes(32))
    }
    assert len(seeds) == 3
    world.run_seed()
    assert queries.get_ring_seed(world.state, eid) == beacon.ring_seed_from(eid, beacon.ring_seed_base(eid, digest) * x)
    # the seed is bound to the election as well
    assert beacon.ring_seed_base(bytes(32), digest) != beacon.ring_seed_base(eid, digest)


def test_no_ballot_before_the_rings_exist():
    world = sealed_world("hard-no-rings")
    eid, opens = world.eid, world.config.opens_at_ms
    key = queries.get_election_key(world.state, eid)
    roll = queries.get_roll(world.state, eid)
    forged = []
    # Anybody can split the roll into rings for themselves, without a seed or with one they like.
    for seed in (None, bytes(32)):
        rings = assign_rings(eid, roll, world.config.ring_size, seed=seed)
        tx = txs.ballot_cast(CHAIN, cast_ballot(world.config, key, rings, world.voters[0], RANKING))
        forged.append((tx, next(ring for ring in rings if world.voters[0].public in ring)))
        for when in (opens - 1, opens, opens + 1):
            rejected(world, tx, "the election is not open$", time_ms=when)
    # with one part of the seed on the chain, still nothing
    world.block([world.tx_seed_share(1)])
    for tx, _ in forged:
        rejected(world, tx, "the election is not open$", time_ms=opens)
    # the seed arrives: the election can open, and only the chain's rings count
    world.block([world.tx_seed_share(2)])
    world.open()
    # The seed is new in every run, so once in a few hundred runs a guess is the voter's real ring: then the
    # ballot is an ordinary one, and there is nothing to refuse.
    real = queries.get_rings(world.state, eid)
    wrong = [tx for tx, ring in forged if ring not in real]
    assert wrong
    for tx in wrong:
        rejected(world, tx, "does not verify")
    world.block([world.tx_ballot(0, RANKING)])
    assert queries.ballot_count(world.state, eid) == 1


def test_an_election_without_a_ring_seed_never_opens():
    world = sealed_world("hard-never-opens")
    world.block([world.tx_seed_share(1)])
    world.block(time_ms=world.config.opens_at_ms)
    assert world.status() == "failed"
    assert world.meta()["failure"] == {
        "dkg_complete": True,
        "reason": "not_ready",
        "ring_seed": False,
        "roll_sealed": True,
    }
    rejected(world, world.tx_seed_share(2), "the election is failed")


# -- B. commit, then reveal ----------------------------------------------------------------


def test_no_commitment_is_accepted_before_every_hash_is_on_the_chain():
    world = World(label="hard-order").create()
    world.make_sessions()
    world.block([world.tx_precommit(1), world.tx_precommit(2)])
    assert world.meta()["dkg_hashes"] == 2
    for i in (1, 2, 3):
        rejected(world, world.tx_commit(i), "commitment hash must be on the chain first")
    assert world.meta()["dkg_commits"] == 0
    world.block([world.tx_precommit(3)])
    assert world.meta()["dkg_hashes"] == 3
    for i in (1, 2, 3):
        accepted(world, world.tx_commit(i))
    assert [world.state.get(schema.k_dkg_hash(world.eid, i)) for i in (1, 2, 3)] == [
        s.commit_hash.hex() for s in world.sessions
    ]
    world.block([world.tx_commit(2)])
    assert world.state.get(schema.k_dkg_salt(world.eid, 2)) == world.sessions[1].commit_salt.hex()
    assert not world.state.has(schema.k_dkg_salt(world.eid, 1))


def test_the_last_dealer_cannot_answer_the_others_commitments():
    """The chain's side of the fixed review finding: dealer 3 sees commitments 1 and 2 and
    grinds a polynomial that fixes four bits of the election key.  The commitment it finds
    is valid; it is refused because it is not the one dealer 3 fixed before it could see."""
    world = World(label="hard-grind").create().precommit()
    eid, bits = world.eid, 4
    world.block([world.tx_commit(1), world.tx_commit(2)])
    transcript = queries.get_dkg_transcript(world.state, eid)
    others = transcript.commitments[0].coefficients[0] + transcript.commitments[1].coefficients[0]
    constant = 1
    while (others + G * constant).x % (1 << bits) != 0:
        constant += 1
    keys = [trustee.transport_key for trustee in world.config.trustees]
    grinder = TrusteeSession(eid, 2, keys, 3, world.transport_secrets[2], [constant, scalar("grind")])
    assert verify_commitment_msg(eid, 2, 3, grinder.commitment)
    biased = ceremony_result(2, 3, list(transcript.commitments) + [grinder.commitment], election_id=eid)[0]
    assert biased.x % (1 << bits) == 0  # what the grinder is after
    for salt in (grinder.commit_salt, world.sessions[2].commit_salt):
        tx = world.tx_commit(3, commitment=grinder.commitment, salt=salt)
        rejected(world, tx, "does not open the hash this trustee published")
    # it cannot swap its hash for the new one either
    rejected(world, world.tx_precommit(3, commitment_hash=grinder.commit_hash), "already published a commitment hash")
    assert world.meta()["dkg_commits"] == 2 and not world.state.has(schema.k_dkg_keys(eid))
    # the polynomial it fixed blind goes through, and the key is the unbiased one
    world.block([world.tx_commit(3)])
    key, _ = ceremony_result(2, 3, [s.commitment for s in world.sessions], election_id=eid)
    assert world.state.get(schema.k_dkg_keys(eid))["election_key"] == key.to_hex() != biased.to_hex()


def test_commitments_that_make_no_ceremony_refuse_the_last_commitment(monkeypatch):
    """The keys are computed when the last commitment arrives.  If the library refuses the
    set, that transaction is rejected like any other and nothing is stored."""
    world = World(label="hard-no-ceremony").create().precommit()
    world.block([world.tx_commit(1), world.tx_commit(2)])
    seen = []

    def refuse(threshold, n, commitments, **kwargs):
        seen.append((threshold, n, len(commitments), kwargs))
        raise CryptoError("these commitments make no ceremony")

    monkeypatch.setattr(handlers, "ceremony_result", refuse)
    rejected(world, world.tx_commit(3), "make no ceremony")
    assert seen == [(2, 3, 3, {"election_id": world.eid})]  # the election id is always given
    assert world.meta()["dkg_commits"] == 2 and not world.state.has(schema.k_dkg_keys(world.eid))
    monkeypatch.undo()
    world.block([world.tx_commit(3)])
    assert world.state.has(schema.k_dkg_keys(world.eid)) and not world.state.has(schema.k_key(world.eid))


def test_a_copied_hash_cannot_be_opened_by_the_copier():
    world = World(label="hard-copy").create()
    world.make_sessions()
    stolen = world.sessions[0].commit_hash
    world.block([world.tx_precommit(1), world.tx_precommit(2), world.tx_precommit(3, commitment_hash=stolen)])
    world.block([world.tx_commit(1), world.tx_commit(2)])
    first = world.sessions[0]
    # with trustee 1's commitment (wrong index), with it relabelled, or with its own
    rejected(world, world.tx_commit(3, commitment=first.commitment, salt=first.commit_salt), "its own commitment")
    relabelled = dataclasses.replace(first.commitment, index=3)
    rejected(world, world.tx_commit(3, commitment=relabelled, salt=first.commit_salt), "does not open the hash")
    rejected(world, world.tx_commit(3), "does not open the hash")
    # so the ceremony cannot finish: the copier has only stopped the election
    assert world.meta()["dkg_commits"] == 2


def test_precommit_rejections():
    world = World(label="hard-precommit").create()
    world.make_sessions()
    eid = world.eid
    accepted(world, world.tx_precommit(1))
    for signer in (world.stranger, world.registrar, world.admin):
        rejected(world, world.tx_precommit(1, signer=signer), "not a trustee")
    good = world.sessions[0].commit_hash.hex()
    for payload in (
        {"commitment_hash": good},
        {"election_id": eid.hex()},
        {"commitment_hash": good, "election_id": eid.hex(), "salt": "00" * 32},
        {"commitment_hash": good[:-2], "election_id": eid.hex()},
        {"commitment_hash": good.upper(), "election_id": eid.hex()},
        {"commitment_hash": good + "00", "election_id": eid.hex()},
        {"commitment_hash": 5, "election_id": eid.hex()},
        {"commitment_hash": None, "election_id": eid.hex()},
        {"commitment_hash": [good], "election_id": eid.hex()},
    ):
        rejected(world, signed_tx(CHAIN, schema.TX_DKG_PRECOMMIT, payload, world.trustee_keys[0]), None)
    with pytest.raises(ValidationError):
        txs.dkg_precommit(CHAIN, eid, b"short", world.trustee_keys[0])
    with pytest.raises(ValidationError):
        txs.dkg_commit(CHAIN, eid, world.sessions[0].commitment, b"short", world.trustee_keys[0])
    world.block([world.tx_precommit(1)])
    rejected(world, world.tx_precommit(1), "already published a commitment hash")  # the replay
    other = world.sessions[1].commit_hash
    rejected(world, world.tx_precommit(1, commitment_hash=other), "already published a commitment hash")
    assert world.state.get(schema.k_dkg_hash(eid, 1)) == good and world.meta()["dkg_hashes"] == 1


# -- D. dkg_ready proves the share -----------------------------------------------------------


@pytest.fixture(scope="module")
def dealt():
    world = World(label="hard-dealt").create().precommit()
    world.block([world.tx_commit(i) for i in (1, 2, 3)])
    world.block([world.tx_shares(i) for i in (1, 2, 3)])
    assert world.receive_all() == [[], [], []]
    return world


def test_dkg_ready_needs_a_proof_of_the_share(dealt):
    world = dealt
    eid = world.eid
    share = world.sessions[0].final_share()
    good = world.sessions[0].ready_proof()
    accepted(world, world.tx_ready(1))
    # the message of the earlier rounds, a bare "ready", is not one any more
    rejected(world, signed_tx(CHAIN, schema.TX_DKG_READY, {"election_id": eid.hex()}, world.trustee_keys[0]), "malformed")
    bad = {
        "no share": beacon.ready_proof(eid, 1, scalar("not-the-share")),
        "another election": beacon.ready_proof(bytes(32), 1, share),
        "a part of a ring seed": beacon.ring_seed_share(eid, bytes(32), 1, share),
        "the verification key itself": dataclasses.replace(good, point=G * share),
        "another point": dataclasses.replace(good, point=good.point + good.point),
        "another proof": dataclasses.replace(good, proof=SigmaProof(good.proof.c, (good.proof.s + 1) % N)),
        "trustee 2's proof relabelled": dataclasses.replace(world.sessions[1].ready_proof(), index=1),
    }
    for name, proof in bad.items():
        rejected(world, world.tx_ready(1, proof=proof), "holds its share does not verify")
    rejected(world, world.tx_ready(1, proof=world.sessions[1].ready_proof()), "prove its own share")
    obj = good.to_obj()
    for payload in (
        {"election_id": eid.hex(), "proof": obj, "more": 1},
        {"election_id": eid.hex(), "proof": {**obj, "index": True}},
        {"election_id": eid.hex(), "proof": {**obj, "index": 0}},
        {"election_id": eid.hex(), "proof": {**obj, "point": "02" + "00" * 32}},
        {"election_id": eid.hex(), "proof": {**obj, "proof": None}},
        {"election_id": eid.hex(), "proof": {k: v for k, v in obj.items() if k != "proof"}},
        {"election_id": eid.hex(), "proof": None},
        {"election_id": eid.hex(), "proof": "ready"},
    ):
        rejected(world, signed_tx(CHAIN, schema.TX_DKG_READY, payload, world.trustee_keys[0]), None)


def test_a_trustee_that_cannot_use_its_share_cannot_complete_the_ceremony():
    """Trustee 3 never opened its boxes: it has no share.  It used to be enough to say "ready"."""
    world = World(label="hard-no-share").create().precommit()
    world.block([world.tx_commit(i) for i in (1, 2, 3)])
    world.block([world.tx_shares(i) for i in (1, 2, 3)])
    transcript = queries.get_dkg_transcript(world.state, world.eid)
    for session in world.sessions[:2]:
        assert session.receive(transcript.commitments, transcript.shares) == []
    world.block([world.tx_ready(1), world.tx_ready(2)])
    with pytest.raises(ValidationError):
        world.sessions[2].ready_proof()
    rejected(world, world.tx_ready(3), "holds its share does not verify")  # World's stand-in proof
    # not even with the other trustees' help short of their shares: their proofs are theirs
    for helper in world.sessions[:2]:
        relabelled = dataclasses.replace(helper.ready_proof(), index=3)
        rejected(world, world.tx_ready(3, proof=relabelled), "holds its share does not verify")
    meta = world.meta()
    assert meta["dkg_ready"] == 2 and not meta["dkg_complete"]
    assert queries.get_election_key(world.state, world.eid) is None
    # once it does hold the share, the ceremony completes and the proofs are on the chain
    assert world.sessions[2].receive(transcript.commitments, transcript.shares) == []
    world.block([world.tx_ready(3)])
    assert world.meta()["dkg_complete"]
    verification = queries.get_verification_keys(world.state, world.eid)
    proofs = queries.get_dkg_transcript(world.state, world.eid).proofs
    assert [proof.index for proof in proofs] == [1, 2, 3]
    assert all(beacon.verify_ready_proof(world.eid, verification, proof) for proof in proofs)
    assert world.state.get(schema.k_key(world.eid)) == world.state.get(schema.k_dkg_keys(world.eid))


# -- E. the tally path combines through combine_batches --------------------------------------


def closed_world(label, **kwargs):
    world = World(label=label, **kwargs).setup().open()
    world.vote([(0, 1, 2, 3), (1, 0), (2,), (3, 2, 1, 0), (0, 1)])
    return world.close()


def test_the_handler_combines_with_combine_batches(monkeypatch):
    world = closed_world("hard-combine-spy")
    seen = []
    real = decryption.combine_batches

    def spy(election_id, threshold, verification_keys, bases, batches, **kwargs):
        seen.append((election_id, threshold, tuple(verification_keys), list(bases), list(batches), kwargs))
        return real(election_id, threshold, verification_keys, bases, batches, **kwargs)

    monkeypatch.setattr(handlers.decryption, "combine_batches", spy)
    world.block([world.tx_decrypt(1, 0, 4)])
    assert seen == []  # nothing has reached the threshold
    world.block([world.tx_decrypt(2, 2, 4)])  # positions 2 and 3 reach the threshold
    assert len(seen) == 1
    election_id, threshold, keys, bases, batches, kwargs = seen[0]
    chain_bases = queries.get_decryption_bases(world.state, world.eid)
    stored = queries.get_decryption_batches(world.state, world.eid)
    assert election_id == world.eid and threshold == 2
    assert keys == queries.get_verification_keys(world.state, world.eid)
    assert batches == list(stored)  # both accepted batches, in chain order
    assert kwargs == {"first_position": 0, "positions": [2, 3]}
    assert bases == list(chain_bases[0:6])  # the bases at the positions the two batches cover
    x = world.joint_secret()
    record = world.state.get(schema.k_dec(world.eid, 0))
    assert record["combined"][2:4] == [(chain_bases[p] * x).to_hex() for p in (2, 3)]
    assert record["combined"][:2] == [None, None] and record["used"][2] == [0, 1]


def test_a_stored_batch_that_does_not_match_the_bases_is_never_combined():
    """A batch in the state whose points are not for the bases being tallied (a bug, a
    corrupt disk, a base that changed) used to be combined on trust into a wrong point.
    Now the share that would complete the position is refused and nothing is combined."""
    world = closed_world("hard-combine-corrupt")
    world.block([world.tx_decrypt(1)])
    completing = world.tx_decrypt(2)
    accepted(world, completing)

    # 1. a stored point changed
    state = copy_of(world)
    stored = state.get(schema.k_batch(world.eid, 0))
    points = list(stored["points"])
    points[1], points[2] = points[2], points[1]
    state.set(schema.k_batch(world.eid, 0), {**stored, "points": points})
    with pytest.raises(ValidationError, match="cannot be combined") as caught:
        app_on(world, state).check_tx(completing)
    assert "handler failed" not in str(caught.value)

    # 2. a stored base changed under an honest batch: the new share is made for the bases
    #    the state now shows, the old one was made for other ciphertexts
    state = copy_of(world)
    bases = list(state.get(schema.k_bases(world.eid, 0)))
    bases[1], bases[2] = bases[2], bases[1]
    state.set(schema.k_bases(world.eid, 0), bases)
    share = world.sessions[1].final_share()
    swapped = [schema.point_from_hex(item) for item in bases]
    batch = decryption.make_batch(world.eid, 2, share, 0, swapped)
    tx = txs.decrypt_share(CHAIN, world.eid, batch, world.trustee_keys[1])
    with pytest.raises(ValidationError, match="cannot be combined"):
        app_on(world, state).check_tx(tx)

    # the untouched chain tallies
    world.block([completing])
    world.block()
    assert world.status() == "tallied"


def test_many_small_batches_are_each_verified_once_and_give_the_same_result(monkeypatch):
    world = closed_world("hard-combine-pieces")
    positions = world.meta()["positions"]
    assert positions == 6
    calls = []
    real = decryption.verify_batch

    def counting(election_id, key, bases, batch):
        calls.append((batch.trustee, batch.first_position, len(batch.points)))
        return real(election_id, key, bases, batch)

    for position in range(positions):
        world.block([world.tx_decrypt(1, position, 1)])
    monkeypatch.setattr(decryption, "verify_batch", counting)
    world.block([world.tx_decrypt(3)])
    monkeypatch.undo()
    # the new batch twice (accepting it, then inside combine_batches), every other one once
    assert sorted(calls) == sorted([(3, 0, 6)] * 2 + [(1, p, 1) for p in range(positions)])
    world.block()
    assert world.status() == "tallied"
    x = world.joint_secret()
    bases = queries.get_decryption_bases(world.state, world.eid)
    record = world.state.get(schema.k_dec(world.eid, 0))
    assert record["combined"] == [(base * x).to_hex() for base in bases]
    assert record["used"] == [[p, 6] for p in range(positions)]
    assert queries.get_result(world.state, world.eid)["ballots"] == 5


# -- F. deadlines ----------------------------------------------------------------------------


def short_deadlines(monkeypatch, ceremony=6, ring_seed=4, decryption_blocks=5):
    monkeypatch.setattr(schema, "CEREMONY_DEADLINE_BLOCKS", ceremony)
    monkeypatch.setattr(schema, "RING_SEED_DEADLINE_BLOCKS", ring_seed)
    monkeypatch.setattr(schema, "DECRYPTION_DEADLINE_BLOCKS", decryption_blocks)


def test_the_deadlines_of_an_election_are_fixed_when_it_is_created(monkeypatch):
    world = World(label="hard-deadline-meta").create()
    assert world.meta()["deadlines"] == {
        "ceremony": schema.CEREMONY_DEADLINE_BLOCKS,
        "decryption": schema.DECRYPTION_DEADLINE_BLOCKS,
        "ring_seed": schema.RING_SEED_DEADLINE_BLOCKS,
    }
    assert (schema.CEREMONY_DEADLINE_BLOCKS, schema.RING_SEED_DEADLINE_BLOCKS, schema.DECRYPTION_DEADLINE_BLOCKS) == (
        43_200,
        43_200,
        302_400,
    )
    assert queries.get_deadlines(world.state, world.eid) == {
        "ceremony": 1 + schema.CEREMONY_DEADLINE_BLOCKS,
        "decryption": None,
        "ring_seed": None,
    }
    assert queries.get_deadlines(world.state, bytes(32)) is None
    # a later change of the constants does not reach an election that exists
    short_deadlines(monkeypatch)
    assert world.meta()["deadlines"]["ceremony"] == 43_200
    world.advance(8)
    assert world.status() == "setup"
    second = other_config(world)
    world.block([txs.election_create(second, world.admin)])
    assert queries.get_meta(world.state, second.election_id)["deadlines"] == {"ceremony": 6, "decryption": 5, "ring_seed": 4}


@pytest.mark.parametrize("progress", ["nothing", "hashes", "commitments", "two ready"])
def test_a_ceremony_that_does_not_finish_fails_the_election(monkeypatch, progress):
    short_deadlines(monkeypatch)
    world = World(label="hard-deadline-dkg-" + progress).create()  # created at height 1: due at height 7
    world.make_sessions()
    expected = {"dkg_commits": 0, "dkg_hashes": 0, "dkg_ready": 0, "dkg_shares": 0}
    if progress != "nothing":
        world.precommit()
        expected["dkg_hashes"] = 3
    if progress in ("commitments", "two ready"):
        world.block([world.tx_commit(i) for i in (1, 2, 3)])
        expected["dkg_commits"] = 3
    if progress == "two ready":
        world.block([world.tx_shares(i) for i in (1, 2, 3)])
        world.receive_all()
        world.block([world.tx_ready(1), world.tx_ready(2)])
        expected.update(dkg_shares=3, dkg_ready=2)
    assert queries.get_deadlines(world.state, world.eid)["ceremony"] == 7
    world.advance(6 - world.app.height)
    assert world.app.height == 6 and world.meta()["status"] == "setup"
    assert world.state.has(schema.k_active(world.eid))
    late = world.tx_ready(3) if progress == "two ready" else world.tx_precommit(1)
    world.block()  # height 7
    meta = world.meta()
    assert meta["status"] == "failed" == world.status() and meta["finished_height"] == 7
    assert meta["failure"] == {"deadline_height": 7, "reason": "ceremony_deadline", **expected}
    assert not world.state.has(schema.k_active(world.eid))  # the slot is free
    rejected(world, late, "the election is failed")
    assert world.config.opens_at_ms > world.now  # long before the opening time
    root = world.app.state_root
    world.advance(3)
    assert world.app.state_root == root


def test_a_ceremony_that_finishes_in_time_is_not_failed_by_the_deadline(monkeypatch):
    short_deadlines(monkeypatch)
    world = World(label="hard-deadline-dkg-ok").create().run_dkg()
    assert world.app.height == 5 and world.meta()["dkg_complete"]
    assert queries.get_deadlines(world.state, world.eid) == {"ceremony": None, "decryption": None, "ring_seed": None}
    world.advance(10)
    assert world.meta()["status"] == "setup"  # waiting for the roll: that ends at the opening time


def test_a_ring_seed_that_is_not_produced_fails_the_election(monkeypatch):
    short_deadlines(monkeypatch, ceremony=50)
    world = sealed_world("hard-deadline-seed")
    start = world.meta()["seed_start_height"]
    assert start == world.app.height
    assert queries.get_deadlines(world.state, world.eid) == {"ceremony": None, "decryption": None, "ring_seed": start + 4}
    world.block([world.tx_seed_share(2)])  # one of the two parts needed
    world.advance(2)
    assert world.app.height == start + 3 and world.meta()["status"] == "setup"
    world.block()
    meta = world.meta()
    assert meta["status"] == "failed" and meta["finished_height"] == start + 4
    assert meta["failure"] == {"deadline_height": start + 4, "reason": "ring_seed_deadline", "ring_seed_shares": 1}
    assert not world.state.has(schema.k_active(world.eid))
    rejected(world, world.tx_seed_share(1), "the election is failed")
    assert queries.get_rings(world.state, world.eid) == ()


def test_a_ring_seed_in_time_and_an_unsealed_roll_are_not_failed_by_the_seed_deadline(monkeypatch):
    short_deadlines(monkeypatch, ceremony=50)
    world = sealed_world("hard-deadline-seed-ok")
    world.advance(2)
    world.run_seed()
    assert queries.get_deadlines(world.state, world.eid)["ring_seed"] is None
    world.advance(8)
    assert world.status() == "ready"
    # no roll seal: the seed is not due, so its deadline does not run (the opening time ends this)
    unsealed = World(label="hard-deadline-seed-unsealed").create().run_dkg()
    unsealed.advance(10)
    assert unsealed.meta()["status"] == "setup" and unsealed.meta()["seed_start_height"] is None


def test_a_decryption_that_is_not_completed_fails_the_election(monkeypatch):
    short_deadlines(monkeypatch, ceremony=50, ring_seed=50)
    world = closed_world("hard-deadline-decrypt")
    closed = world.meta()["closed_height"]
    assert closed == world.app.height and world.meta()["status"] == "closed"
    assert queries.get_deadlines(world.state, world.eid) == {"ceremony": None, "decryption": closed + 5, "ring_seed": None}
    assert queries.result_json(world.state, world.eid)["decryption_deadline_height"] == closed + 5
    world.block([world.tx_decrypt(1)])  # one trustee of the two needed
    world.block([world.tx_decrypt(2, 0, 3)])  # and half of another
    world.advance(2)
    assert world.app.height == closed + 4 and world.meta()["status"] == "closed"
    late = world.tx_decrypt(2, 3, 3)
    accepted(world, late)
    world.block()
    meta = world.meta()
    assert meta["status"] == "failed" and meta["finished_height"] == closed + 5
    assert meta["failure"] == {"combined": 3, "deadline_height": closed + 5, "positions": 6, "reason": "decryption_deadline"}
    assert not world.state.has(schema.k_active(world.eid))
    assert queries.get_result(world.state, world.eid) is None
    rejected(world, late, "only while the election is closed")
    outcome = queries.result_json(world.state, world.eid)
    assert outcome["status"] == "failed" and outcome["decryption_deadline_height"] is None


def test_the_last_share_in_the_deadline_block_still_tallies(monkeypatch):
    """Transactions run before the end-of-block hook: a decryption completed in the very
    block of the deadline is counted, not failed."""
    short_deadlines(monkeypatch, ceremony=50, ring_seed=50)
    world = closed_world("hard-deadline-decrypt-ok")
    closed = world.meta()["closed_height"]
    world.block([world.tx_decrypt(1)])
    world.advance(3)
    assert world.app.height == closed + 4
    world.block([world.tx_decrypt(3)])
    assert world.app.height == closed + 5 and world.status() == "tallied"
    assert queries.get_result(world.state, world.eid)["winner"] is not None


def test_a_failed_election_frees_its_slot(monkeypatch):
    short_deadlines(monkeypatch, ceremony=3)
    monkeypatch.setattr(handlers, "MAX_ACTIVE_ELECTIONS", 1)
    world = World(label="hard-deadline-slot").create()
    second = txs.election_create(other_config(world), world.admin)
    rejected(world, second, "in progress at once")
    world.advance(3)
    assert world.status() == "failed"
    accepted(world, second)


# -- the builders ------------------------------------------------------------------------------


def test_builders_refuse_what_is_not_a_proof():
    world = World(label="hard-builders")
    for bad in (None, {}, "proof", world.voters[0]):
        with pytest.raises(ValidationError):
            txs.dkg_ready(CHAIN, world.eid, bad, world.trustee_keys[0])
        with pytest.raises(ValidationError):
            txs.ring_seed_share(CHAIN, world.eid, bad, world.trustee_keys[0])
    with pytest.raises(CryptoError):
        beacon.ring_seed_share(world.eid, b"short", 1, 5)
    assert schema.TX_DKG_PRECOMMIT in schema.SIGNED_TX_TYPES and schema.TX_RING_SEED_SHARE in schema.SIGNED_TX_TYPES
    assert (schema.TAG_RING_BASE, schema.TAG_RING_SEED, schema.TAG_SHARE_BASE) == (
        "election/ring-seed-base",
        "medivote/election/ring-seed",
        "election/share-proof-base",
    )
