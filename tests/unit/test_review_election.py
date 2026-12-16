"""Round-5 review of the election application: tests that try to break it.

Sections

A. who may send what, when: every transaction type, in every phase, from every role
B. the ceremony and the deadlines, at the boundary block and one either side
C. the ring seed: every threshold subset in every order gives the same seed
D. ballots: a cyclic pairwise preference, and a ring signature for another ring size
E. decryption: the same result from every set of trustees
F. the roll digest and the rings from stored encodings equal ``protocol.roll``
G. costs: declared for every type, never raising, and a full block inside a stated time
H. views: nothing shown as final that can still change

Rejections use ``ChainApp.check_tx`` (the whole validation on a fork that is
thrown away).  Times are CPU times (``time.process_time``), so that another
process on the machine does not change them.
"""

import copy
import hashlib
import itertools
import time

import pytest

from medivote.chain.genesis import ChainParams, Genesis
from medivote.chain.tx import signed_tx, unsigned_tx
from medivote.codec import canonical_bytes, tagged_hash
from medivote.crypto.group import base_mul
from medivote.election import handlers, queries, schema, txs
from medivote.errors import CryptoError, ValidationError
from medivote.protocol import beacon, decryption, pairwise
from medivote.protocol import roll as roll_module
from medivote.protocol.decryption import make_batch
from medivote.protocol.dkg import commitment_hash, make_complaint
from medivote.protocol.pairwise import PairwiseBallot
from medivote.protocol.voter import VoterKey

from .test_election_support import CHAIN, GENESIS_TIME, World, scalar


def refusal(world, tx, time_ms=None):
    """Why ``tx`` is refused now, or ``None`` if it is accepted.  A crashing handler fails the test."""
    try:
        world.app.check_tx(tx, time_ms=time_ms)
    except ValidationError as exc:
        assert "handler failed" not in str(exc), str(exc)
        return str(exc)
    return None


def clone(world):
    """Another chain application that executed the same blocks: a second node."""
    twin = copy.copy(world)
    twin.app = world.new_app()
    for block in world.blocks:
        twin.app.apply_block(block)
    twin.blocks = list(world.blocks)
    twin.plain = list(world.plain)
    assert twin.app.state_root == world.app.state_root
    return twin


def short_deadlines(monkeypatch, ceremony=8, ring_seed=4, decryption_blocks=5):
    monkeypatch.setattr(schema, "CEREMONY_DEADLINE_BLOCKS", ceremony)
    monkeypatch.setattr(schema, "RING_SEED_DEADLINE_BLOCKS", ring_seed)
    monkeypatch.setattr(schema, "DECRYPTION_DEADLINE_BLOCKS", decryption_blocks)


def advance_to(world, height):
    """Empty blocks until the next block is block ``height``."""
    assert world.app.height < height
    world.advance(height - 1 - world.app.height)
    assert world.app.height == height - 1


# -- A. who may send what, when ---------------------------------------------------------------

KINDS = ("create", "precommit", "commit", "shares", "complaint", "ready", "roll_add", "roll_seal", "seed", "decrypt")
ROLES = ("admin", "registrar", "trustee", "impostor", "stranger")
CREATE = ("create", "admin")
ROLL = {("roll_add", "registrar"), ("roll_seal", "registrar")}

#: Everything that is accepted, by phase.  Anything not listed must be refused.
#: "trustee" is the trustee the material belongs to, "impostor" another trustee
#: signing the same material.  A second election can always be created (by an
#: administrator only), which is the ``CREATE`` entry of every row.
ALLOWED = {
    "none": {CREATE},
    # a hash is only a hash: any trustee who has published none may publish this one (it cannot open it)
    "created": {CREATE, ("precommit", "trustee"), ("precommit", "impostor")} | ROLL,
    "hashed": {CREATE, ("commit", "trustee")} | ROLL,
    "committed": {CREATE, ("shares", "trustee")} | ROLL,
    # a complaint against a good share is accepted too: it fails the election and names the complainer
    "shared": {CREATE, ("ready", "trustee"), ("complaint", "trustee")} | ROLL,
    "complete": {CREATE} | ROLL,
    "sealed": {CREATE, ("seed", "trustee")},
    "ready": {CREATE},
    "open": {CREATE, ("ballot", "anyone")},
    "closed": {CREATE, ("decrypt", "trustee")},
    "tallied": {CREATE},
    "failed": {CREATE},
}


class Table:
    """One election walked through every phase, with one transaction of every kind for every role."""

    def __init__(self, label):
        self.world = World(label=label, n_voters=6)
        self.world.make_sessions()
        self.shares = [session.shares() for session in self.world.sessions]
        self.extra = 0
        self.ballot_tx = None
        # A ballot for the phases in which this election has no rings yet: cast in
        # another election of the same chain that is open (it must be refused anyway).
        other = World(label=label + "-other").setup().open()
        self.early_ballot = other.tx_ballot(0, (0, 1, 2, 3))

    def signers(self, kind):
        w = self.world
        one, two, three = w.trustee_keys
        owner, impostor = (two, three) if kind == "complaint" else (one, two)
        return {"admin": w.admin, "registrar": w.registrar, "trustee": owner, "impostor": impostor, "stranger": w.stranger}

    def material(self, kind, signer):
        """A transaction of ``kind`` signed by ``signer``, as valid as the state allows."""
        w = self.world
        meta = w.meta()
        session = w.sessions[0]
        if kind == "create":
            # a second election, opening long after this one has ended (one that opens in the past is refused)
            other = World(label="table-second-election", opens_in=10**9).config
            return txs.election_create(other, signer)
        if kind == "precommit":
            return w.tx_precommit(1, signer=signer)
        if kind == "commit":
            return w.tx_commit(1, signer=signer)
        if kind == "shares":
            return w.tx_shares(1, signer=signer, shares=self.shares[0])
        if kind == "complaint":
            complaint = make_complaint(w.eid, 2, 1, w.transport_secrets[1], self.shares[0].boxes[0])
            return txs.dkg_complaint(CHAIN, w.eid, complaint, signer)
        if kind == "ready":
            return w.tx_ready(1, signer=signer)
        if kind == "roll_add":
            self.extra += 1
            return w.tx_roll_add([VoterKey(scalar(f"table-extra-{self.extra}"))], signer=signer)
        if kind == "roll_seal":
            if meta is None:
                return txs.roll_seal(CHAIN, w.eid, bytes(32), 5, signer)
            return w.tx_roll_seal(signer=signer)
        try:
            share = session.final_share()
        except ValidationError:
            share = scalar("table-no-share")
        if kind == "seed":
            digest = bytes.fromhex(meta["roll_digest"]) if meta and meta["roll_sealed"] else bytes(32)
            return txs.ring_seed_share(CHAIN, w.eid, beacon.ring_seed_share(w.eid, digest, 1, share), signer)
        assert kind == "decrypt"
        bases = queries.get_decryption_bases(w.state, w.eid) if meta else ()
        batch = make_batch(w.eid, 1, share, 0, list(bases) or [base_mul(7)])
        return txs.decrypt_share(CHAIN, w.eid, batch, signer)

    def accepted(self):
        """Every (kind, role) that ``check_tx`` accepts now."""
        w = self.world
        found = set()
        for kind in KINDS:
            for role, signer in self.signers(kind).items():
                if refusal(w, self.material(kind, signer)) is None:
                    found.add((kind, role))
        if refusal(w, self.ballot_tx or self.early_ballot) is None:
            found.add(("ballot", "anyone"))
        return found


def test_every_transaction_type_in_every_phase_from_every_role():
    table = Table("table")
    w = table.world
    seen = {}

    def phase(name):
        seen[name] = table.accepted()

    phase("none")
    w.block([w.tx_create(), w.tx_roll_add(w.voters[:5])])
    phase("created")
    w.block([w.tx_precommit(i) for i in (1, 2, 3)])
    phase("hashed")
    w.block([w.tx_commit(i) for i in (1, 2, 3)])
    phase("committed")
    w.block([w.tx_shares(i, shares=table.shares[i - 1]) for i in (1, 2, 3)])
    assert w.receive_all() == [[], [], []]
    phase("shared")
    w.block([w.tx_ready(i) for i in (1, 2, 3)])
    assert w.meta()["dkg_complete"] is True
    phase("complete")
    w.block([w.tx_roll_seal()])
    phase("sealed")
    w.run_seed((2, 3))  # without trustee 1, whose part is the one the table offers afterwards
    assert w.status() == "ready"
    table.ballot_tx = w.tx_ballot(4, (3, 2, 1, 0))  # a voter who never casts it in a block
    phase("ready")
    w.open()
    assert w.status() == "open"
    phase("open")
    w.vote([(0, 1, 2, 3), (1, 0, 2, 3), (0, 2, 1, 3)])
    w.close()
    assert w.status() == "closed"
    phase("closed")
    w.decrypt((2, 3))
    assert w.status() == "tallied"
    phase("tallied")

    assert list(seen) == [name for name in ALLOWED if name != "failed"]
    for name, found in seen.items():
        assert found == ALLOWED[name], (name, sorted(found ^ ALLOWED[name]))


def test_nothing_but_a_new_election_is_accepted_once_an_election_has_failed(monkeypatch):
    table = Table("table-failed")  # before the deadlines shrink: it runs another election to its opening
    short_deadlines(monkeypatch, ceremony=3)
    w = table.world
    w.block([w.tx_create(), w.tx_roll_add(w.voters[:5])])
    w.advance(3)
    assert w.status() == "failed"
    assert table.accepted() == ALLOWED["failed"]


def test_the_envelope_decides_who_signs():
    world = World(label="table-envelope").setup().open()
    ballot = world.tx_ballot(0, (0, 1, 2, 3))
    assert refusal(world, ballot) is None
    signed = signed_tx(CHAIN, ballot.type, ballot.payload, world.stranger)
    assert "must not be signed" in refusal(world, signed) or "unsigned" in refusal(world, signed)
    for tx in (world.tx_roll_add([VoterKey(scalar("envelope"))]), world.tx_create(config=World(label="env-2").config)):
        assert refusal(world, unsigned_tx(CHAIN, tx.type, tx.payload)) is not None


# -- B. the ceremony and the deadlines --------------------------------------------------------


def test_the_commitment_hash_covers_the_election_the_trustee_and_the_whole_commitment():
    world = World(label="binding")
    other = World(label="binding-other")
    world.make_sessions()
    one, two = world.sessions[0], world.sessions[1]
    opened = commitment_hash(world.eid, one.commitment, one.commit_salt)
    assert opened == one.commit_hash
    assert commitment_hash(other.eid, one.commitment, one.commit_salt) != opened
    assert commitment_hash(world.eid, one.commitment, bytes(len(one.commit_salt))) != opened
    assert commitment_hash(world.eid, two.commitment, one.commit_salt) != opened
    # the hash is over the commitment's whole encoding: the trustee's index, every coefficient, the proof
    obj = one.commitment.to_obj()
    assert sorted(obj) == ["coefficients", "index", "proof"] and obj["index"] == 1
    assert len(obj["coefficients"]) == world.config.threshold
    assert opened == tagged_hash("medivote/dkg/commitment-hash", world.eid, one.commit_salt, canonical_bytes(obj))
    for name, other_value in (("index", 2), ("coefficients", obj["coefficients"][::-1]), ("proof", two.commitment.to_obj()["proof"])):
        changed = dict(obj, **{name: other_value})
        assert tagged_hash("medivote/dkg/commitment-hash", world.eid, one.commit_salt, canonical_bytes(changed)) != opened


def test_a_hash_can_be_published_once_and_opened_only_by_its_own_commitment():
    world = World(label="binding-chain").create()
    world.make_sessions()
    again = World(label="binding-chain")  # the same trustees with other polynomials
    again.make_sessions()
    world.block([world.tx_precommit(1)])
    assert "already" in refusal(world, world.tx_precommit(1))
    assert "already" in refusal(world, world.tx_precommit(1, commitment_hash=again.sessions[0].commit_hash))
    # nobody commits before every hash is there, so nobody chooses after seeing a commitment
    assert refusal(world, world.tx_commit(1)) is not None
    world.block([world.tx_precommit(2), world.tx_precommit(3, commitment_hash=world.sessions[0].commit_hash)])
    # trustee 3 copied trustee 1's hash: it can open neither that commitment nor its own
    assert refusal(world, world.tx_commit(1, signer=world.trustee_keys[2])) is not None
    assert refusal(world, world.tx_commit(3)) is not None
    # trustee 1 reveals something else: another commitment, or the same with another salt
    assert refusal(world, world.tx_commit(1, commitment=again.sessions[0].commitment)) is not None
    assert refusal(world, world.tx_commit(1, salt=again.sessions[0].commit_salt)) is not None
    assert refusal(world, world.tx_commit(1)) is None


def test_one_silent_trustee_fails_the_ceremony_and_is_named(monkeypatch):
    short_deadlines(monkeypatch, ceremony=6)
    world = World(label="silent").create()
    world.make_sessions()
    world.block([world.tx_precommit(1), world.tx_precommit(2)])
    deadline = queries.get_deadlines(world.state, world.eid)["ceremony"]
    advance_to(world, deadline)
    assert world.status() == "setup"
    world.block()
    assert world.status() == "failed"
    failure = world.meta()["failure"]
    assert failure["reason"] == "ceremony_deadline" and failure["deadline_height"] == deadline
    assert (failure["dkg_hashes"], failure["dkg_commits"]) == (2, 0)
    # the record counts; the ceremony view says who: trustee 3 published nothing, and nobody is blamed wrongly
    view = queries.ceremony_json(world.state, world.eid)
    assert [entry["commitment_hash"] is None for entry in view["trustees"]] == [False, False, True]
    assert view["election_key"] is None and view["failure"] == failure


@pytest.mark.parametrize("offset", [-1, 0, 1])
def test_the_ceremony_deadline_at_the_boundary_block(monkeypatch, offset):
    short_deadlines(monkeypatch, ceremony=8)
    world = World(label=f"deadline-ceremony-{offset}").create()
    world.make_sessions()
    world.precommit()
    world.block([world.tx_commit(i) for i in (1, 2, 3)])
    world.block([world.tx_shares(i) for i in (1, 2, 3)])
    world.receive_all()
    world.block([world.tx_ready(1), world.tx_ready(2)])
    deadline = queries.get_deadlines(world.state, world.eid)["ceremony"]
    assert deadline == 1 + 8  # created in block 1
    advance_to(world, deadline + offset)
    last = world.tx_ready(3)
    if offset <= 0:  # the deadline block itself still counts: its transactions run before the deadline does
        world.block([last])
        assert world.meta()["dkg_complete"] is True and world.status() == "setup"
        assert queries.get_election_key(world.state, world.eid) is not None
    else:
        assert world.status() == "failed"
        assert refusal(world, last) is not None
        assert queries.get_election_key(world.state, world.eid) is None


@pytest.mark.parametrize("offset", [-1, 0, 1])
def test_the_decryption_deadline_at_the_boundary_block(monkeypatch, offset):
    short_deadlines(monkeypatch, decryption_blocks=5)
    world = World(label=f"deadline-decryption-{offset}").setup().open()
    world.vote([(0, 1, 2, 3), (1, 0, 2, 3), (2, 1, 0, 3)])
    world.close()
    deadline = queries.get_deadlines(world.state, world.eid)["decryption"]
    assert deadline == world.app.height + 5
    world.block([world.tx_decrypt(1)])
    last = world.tx_decrypt(2)
    advance_to(world, deadline + offset)
    if offset <= 0:
        world.block([last])
        assert world.status() == "tallied" and queries.get_result(world.state, world.eid) is not None
    else:
        assert world.status() == "failed"
        assert refusal(world, last) is not None
        assert queries.get_result(world.state, world.eid) is None  # absent, never wrong


def test_the_opening_and_closing_times_at_the_boundary_millisecond():
    world = World(label="boundary-times").create().run_dkg()
    world.block([world.tx_roll_add()])
    world.block([world.tx_roll_seal()])
    world.block([world.tx_seed_share(1)])
    opens, closes = world.config.opens_at_ms, world.config.closes_at_ms
    last = world.tx_seed_share(2)
    assert refusal(world, last, time_ms=opens - 1) is None
    assert refusal(world, last, time_ms=opens) is not None  # an election without rings at its opening has failed
    world.block([last], time_ms=opens - 1)
    assert world.status() == "ready"
    ballot = world.tx_ballot(0, (0, 1, 2, 3))
    assert refusal(world, ballot, time_ms=opens - 1) is not None
    assert world.app.height > 0 and world.now == opens - 1
    world.block(time_ms=opens)
    assert refusal(world, ballot, time_ms=opens) is None
    assert refusal(world, ballot, time_ms=closes - 1) is None
    assert refusal(world, ballot, time_ms=closes) is not None
    assert refusal(world, world.tx_decrypt(1) if queries.get_decryption_bases(world.state, world.eid) else world.tx_seed_share(3)) is not None


# -- C. the ring seed -------------------------------------------------------------------------


def test_every_threshold_subset_in_every_order_gives_the_same_seed_and_rings():
    world = World(label="seed-subsets", n_voters=11, ring_size=4).create().run_dkg()
    world.block([world.tx_roll_add()])
    world.block([world.tx_roll_seal()])
    outcomes = set()
    for first, second in itertools.permutations((1, 2, 3), 2):
        for together in (True, False):
            twin = clone(world)
            if together:
                twin.block([twin.tx_seed_share(first), twin.tx_seed_share(second)])
            else:
                twin.block([twin.tx_seed_share(first)])
                assert twin.meta()["ring_seed"] is None and queries.get_rings(twin.state, twin.eid) == ()
                twin.block([twin.tx_seed_share(second)])
            seed = queries.get_ring_seed(twin.state, twin.eid)
            assert seed == world.expected_ring_seed()
            rings = queries.get_rings(twin.state, twin.eid)
            assert rings == tuple(
                tuple(ring)
                for ring in roll_module.assign_rings(
                    twin.eid, queries.get_roll(twin.state, twin.eid), twin.config.ring_size, seed=seed
                )
            )
            outcomes.add((seed, tuple(tuple(p.to_hex() for p in ring) for ring in rings)))
            # a third part changes nothing and is refused
            third = ({1, 2, 3} - {first, second}).pop()
            assert refusal(twin, twin.tx_seed_share(third)) is not None
    assert len(outcomes) == 1


def test_a_seed_part_is_checked_against_its_own_trustee_the_sealed_roll_and_the_base():
    world = World(label="seed-proof").create().run_dkg()
    world.block([world.tx_roll_add()])
    world.block([world.tx_roll_seal()])
    digest = bytes.fromhex(world.meta()["roll_digest"])
    one, two = world.sessions[0].final_share(), world.sessions[1].final_share()
    good = beacon.ring_seed_share(world.eid, digest, 1, one)
    assert refusal(world, txs.ring_seed_share(CHAIN, world.eid, good, world.trustee_keys[0])) is None
    other_roll = hashlib.sha256(b"another roll").digest()
    other_election = World(label="seed-proof-other").eid
    for partial in (
        beacon.ring_seed_share(world.eid, digest, 1, two),  # another trustee's share under index 1
        beacon.ring_seed_share(world.eid, other_roll, 1, one),  # the base of another roll
        beacon.ring_seed_share(other_election, digest, 1, one),  # the base of another election
        beacon.ready_proof(world.eid, 1, one),  # a proof on the ceremony's base, not the seed's
        beacon.ring_seed_share(world.eid, digest, 1, scalar("a chosen value")),  # a value the trustee prefers
    ):
        assert refusal(world, txs.ring_seed_share(CHAIN, world.eid, partial, world.trustee_keys[0])) is not None
    # the right part of trustee 2 sent by trustee 1
    theirs = beacon.ring_seed_share(world.eid, digest, 2, two)
    assert refusal(world, txs.ring_seed_share(CHAIN, world.eid, theirs, world.trustee_keys[0])) is not None
    # one key more on the roll would have given another base, and the roll cannot change any more
    assert beacon.ring_seed_base(world.eid, digest) != beacon.ring_seed_base(world.eid, other_roll)
    assert refusal(world, world.tx_roll_add([VoterKey(scalar("late"))])) is not None
    assert refusal(world, world.tx_roll_seal()) is not None


def test_no_seed_part_counts_before_the_ceremony_is_complete_and_the_roll_is_sealed():
    """The roll may be sealed first: the seed still waits for every trustee's proof of its share."""
    world = World(label="seed-order").create()
    world.make_sessions()
    world.precommit()
    world.block([world.tx_commit(i) for i in (1, 2, 3)])
    world.block([world.tx_shares(i) for i in (1, 2, 3)])
    world.receive_all()
    world.block([world.tx_roll_add()])
    digest = roll_module.roll_digest(queries.get_roll(world.state, world.eid))
    early = txs.ring_seed_share(
        CHAIN, world.eid, world.sessions[0].ring_seed_share(digest), world.trustee_keys[0]
    )
    assert refusal(world, early) is not None  # not sealed: the registrar could still change the base
    world.block([world.tx_roll_seal(), world.tx_ready(1), world.tx_ready(2)])
    assert refusal(world, early) is not None  # sealed, and one trustee has not proven its share
    assert world.meta()["seed_start_height"] is None
    world.block([world.tx_ready(3)])
    assert refusal(world, early) is None
    assert world.meta()["seed_start_height"] == world.app.height  # the seed's deadline starts only now


# -- D. ballots -------------------------------------------------------------------------------


def forged_pairwise(world, voter, bits, triple_proofs=None):
    """A ring-signed pairwise ballot over ``bits``, with honest bit proofs and the triple proofs given."""
    eid, config = world.eid, world.config
    key = queries.get_election_key(world.state, eid)
    rings = queries.get_rings(world.state, eid)
    x = world.voters[voter].secret
    ring_index = pairwise.ring_of(rings, base_mul(x))
    members = pairwise.ring_members(rings[ring_index], config.ring_size)
    image = pairwise.lsag.key_image(x, eid)
    n = config.n_candidates
    if triple_proofs is None:
        ciphertexts, bit_proofs, triple_proofs = pairwise._encrypt_and_prove(key, eid, image, n, bits)
    else:
        encrypted = [pairwise.elgamal.encrypt(key, bit) for bit in bits]
        ciphertexts = tuple(ct for ct, _ in encrypted)
        bit_proofs = tuple(
            pairwise.bitproof.prove_in_set(key, ct, bit, r, pairwise._BIT, pairwise._bit_context(eid, image, i, j))
            for (i, j), (ct, r), bit in zip(pairwise.pairs(n), encrypted, bits)
        )
    body = pairwise._body_obj(eid, ring_index, ciphertexts, bit_proofs, triple_proofs)
    signature = pairwise.lsag.sign(pairwise._signing_digest(body), members, x, eid)
    return PairwiseBallot(
        election_id=eid,
        ring_index=ring_index,
        ciphertexts=ciphertexts,
        bit_proofs=bit_proofs,
        triple_proofs=triple_proofs,
        signature=signature,
    )


def test_a_cyclic_pairwise_preference_is_refused():
    world = World(mode="pairwise", n_candidates=3, label="cyclic").setup().open()
    assert pairwise.pairs(3) == ((0, 1), (0, 2), (1, 2))
    transitive, cyclic = (1, 1, 1), (1, 0, 1)  # 0>1>2, and 0>1, 1>2, 2>0
    honest = forged_pairwise(world, 0, transitive)
    assert refusal(world, txs.ballot_cast(CHAIN, honest)) is None  # the forger's tools make valid ballots
    # an honest prover cannot prove the cycle at all
    key = queries.get_election_key(world.state, world.eid)
    with pytest.raises(CryptoError):
        pairwise._encrypt_and_prove(key, world.eid, honest.key_image, 3, cyclic)
    # every bit is a bit and proved so; the triple proofs are those of the voter's own honest ballot
    forged = forged_pairwise(world, 0, cyclic, triple_proofs=honest.triple_proofs)
    assert "does not verify" in refusal(world, txs.ballot_cast(CHAIN, forged))
    # the other cycle, and a ballot that is all cycles' complement, likewise
    for bits in ((0, 1, 0),):
        again = forged_pairwise(world, 1, bits, triple_proofs=forged_pairwise(world, 1, (0, 0, 0)).triple_proofs)
        assert "does not verify" in refusal(world, txs.ballot_cast(CHAIN, again))


def test_a_ballot_signed_for_another_ring_size_never_makes_the_node_decode_the_ring(monkeypatch):
    world = World(label="ring-size", n_voters=9, ring_size=4).setup().open()
    sizes = queries.ring_sizes(world.state, world.eid)
    assert len(sizes) == 2 and len(set(sizes)) == 2  # 4 and 5: the short tail joins a ring
    rings = queries.get_rings(world.state, world.eid)
    voter = next(v for v in world.voters if v.public in rings[0])
    ballot = world.ballot(voter, (0, 1, 2, 3))
    assert ballot.ring_index == 0
    payload = txs.ballot_cast(CHAIN, ballot).payload
    assert refusal(world, unsigned_tx(CHAIN, "ballot_cast", payload)) is None
    wrong = copy.deepcopy(payload)
    wrong["ballot"]["ring_index"] = 1  # a ring of another size
    decoded = []
    real = handlers.load_ring

    def watching(state, election_id, index):
        decoded.append(index)
        return real(state, election_id, index)

    monkeypatch.setattr(handlers, "load_ring", watching)
    assert "does not verify" in refusal(world, unsigned_tx(CHAIN, "ballot_cast", wrong))
    assert decoded == []
    assert refusal(world, unsigned_tx(CHAIN, "ballot_cast", payload)) is None
    assert decoded == [0]


# -- E. decryption ----------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["encrypted_ranking", "pairwise"])
def test_every_set_of_trustees_and_every_cut_gives_the_same_result(mode):
    world = World(mode=mode, label="sets-" + mode, n_voters=5).setup().open()
    world.vote([(0, 1, 2, 3), (1, 0, 2, 3), (0, 2, 1, 3), (3, 0, 1, 2), (0, 1, 3, 2)])
    world.close()
    positions = world.meta()["positions"]
    results = []
    for trustees in ((1, 2), (2, 1), (1, 3), (3, 2), (1, 2, 3)):
        twin = clone(world)
        twin.decrypt(trustees)
        results.append(queries.get_result(twin.state, twin.eid))
    # in pieces, interleaved, from three trustees: the first two parts of each position decide it
    twin = clone(world)
    half = positions // 2
    twin.block([twin.tx_decrypt(3, 0, half), twin.tx_decrypt(1, half, positions - half)])
    assert twin.status() == "closed"
    twin.block([twin.tx_decrypt(2, half, positions - half), twin.tx_decrypt(1, 0, half)])
    results.append(queries.get_result(twin.state, twin.eid))
    assert twin.status() == "tallied"
    assert results[0] is not None and all(result == results[0] for result in results)
    assert results[0]["ballots"] == 5


def test_a_trustee_cannot_publish_a_wrong_part_or_a_part_of_other_positions():
    world = World(label="wrong-part").setup().open()
    world.vote([(0, 1, 2, 3), (1, 0, 2, 3), (0, 2, 1, 3)])
    world.close()
    bases = list(queries.get_decryption_bases(world.state, world.eid))
    assert len(bases) == world.meta()["positions"] == 4  # three ballots and the tie seed
    one, two = world.sessions[0].final_share(), world.sessions[1].final_share()
    key = world.trustee_keys[0]

    def send(batch):
        return refusal(world, txs.decrypt_share(CHAIN, world.eid, batch, key))

    assert send(make_batch(world.eid, 1, one, 0, bases)) is None
    assert send(make_batch(world.eid, 1, two, 0, bases)) is not None  # not its share
    assert send(make_batch(world.eid, 1, one, 0, list(reversed(bases)))) is not None  # other bases
    assert send(make_batch(world.eid, 1, one, 1, bases[:2])) is not None  # the right points one place off
    assert send(make_batch(world.eid, 1, one, 3, bases[3:] + [base_mul(5)])) is not None  # past the end
    assert send(make_batch(World(label="wrong-part-2").eid, 1, one, 0, bases)) is not None
    world.block([world.tx_decrypt(1, 0, 2)])
    assert send(make_batch(world.eid, 1, one, 1, bases[1:])) is not None  # position 1 again
    assert send(make_batch(world.eid, 1, one, 2, bases[2:])) is None


# -- F. the roll from its stored encodings ----------------------------------------------------


@pytest.mark.parametrize("ring_size", [2, 3, 4, 7, 16])
def test_digest_and_rings_from_encodings_equal_the_ones_from_points(ring_size):
    election = hashlib.sha256(b"review-rings").digest()
    points = [base_mul(scalar(f"ring-key-{i}")) for i in range(45)]
    for count in list(range(2, 20)) + [31, 32, 33, 45]:
        chosen = points[:count]
        encodings = [bytes.fromhex(p.to_hex()) for p in chosen]  # in any order: both sort
        digest = roll_module.roll_digest(chosen)
        assert schema.roll_digest_of(encodings) == digest
        assert schema.roll_digest_of(reversed(encodings)) == digest
        for seed in (bytes(32), hashlib.sha256(bytes([count])).digest()):
            expected = roll_module.assign_rings(election, chosen, ring_size, seed=seed)
            found = schema.rings_of(election, encodings, ring_size, seed)
            assert [[m.hex() for m in ring] for ring in found] == [[p.to_hex() for p in ring] for ring in expected]


def test_rings_from_encodings_refuse_what_assign_rings_refuses():
    election = hashlib.sha256(b"review-rings").digest()
    keys = [bytes.fromhex(base_mul(scalar(f"ring-key-{i}")).to_hex()) for i in range(6)]
    seed = bytes(32)
    assert len(schema.rings_of(election, keys, 3, seed)) == 2
    mirrored = bytes([keys[0][0] ^ 1]) + keys[0][1:]  # the same x coordinate: the negated key
    for bad in (keys[:1], keys + [keys[0]], keys + [mirrored], keys + [b"\x04" + keys[0][1:]], keys + [keys[0][:32]]):
        with pytest.raises(ValidationError):
            schema.rings_of(election, bad, 3, seed)
    for size, chosen in ((1, seed), (3, None), (3, b"short")):
        with pytest.raises(ValidationError):
            schema.rings_of(election, keys, size, chosen)  # type: ignore[arg-type]


def test_the_handlers_use_the_stored_encodings_and_roll_json_agrees():
    world = World(label="encodings", n_voters=9, ring_size=4).create().run_dkg()
    world.block([world.tx_roll_add()])
    view = queries.roll_json(world.state, world.eid)
    roll = queries.get_roll(world.state, world.eid)
    assert view["sealed"] is False and view["digest"] == roll_module.roll_digest(roll).hex()
    assert sorted(schema.roll_encodings(world.state, world.eid)) == sorted(bytes.fromhex(p.to_hex()) for p in roll)
    assert refusal(world, world.tx_roll_seal(digest=bytes(32))) is not None
    assert refusal(world, world.tx_roll_seal(count=8)) is not None
    world.block([world.tx_roll_seal()])
    assert queries.roll_json(world.state, world.eid)["digest"] == view["digest"]


# -- G. costs ---------------------------------------------------------------------------------

#: The stated time: a transaction takes at most this much CPU for every unit it
#: declares, with every cache cold.  The costs are set so that a unit is about a
#: millisecond on an idle core of this machine; the test allows three, because
#: other work on the machine slows a core down.  A block of the default limit
#: (2000 units) therefore stays inside six CPU seconds of transaction checking.
MS_PER_UNIT = 3.0
FIXED_MS = 3.0  # what one check costs outside the handler (envelope, signature, fork)


def cold():
    schema.point_from_hex.cache_clear()
    schema._config_from_bytes.cache_clear()
    schema._ring_from_hex.cache_clear()


def check_ms(world, tx, time_ms=None):
    """CPU milliseconds of one whole check of ``tx`` with cold caches (the better of two)."""
    best = None
    for _ in range(2):
        cold()
        fresh = type(tx)(chain_id=tx.chain_id, type=tx.type, payload=tx.payload, signer=tx.signer, signature=tx.signature)
        start = time.process_time()
        world.app.check_tx(fresh, time_ms=time_ms)
        spent = (time.process_time() - start) * 1000
        best = spent if best is None else min(best, spent)
    return best


def within(world, name, tx, report, time_ms=None):
    cost = world.app.tx_cost(tx)
    assert cost == handlers.election_tx_cost(world.state, tx) >= 1
    spent = check_ms(world, tx, time_ms)
    report.append(f"{name}: {spent:.1f} ms for {cost} units")
    assert spent <= MS_PER_UNIT * cost + FIXED_MS, report[-1]


def test_every_election_transaction_is_charged_for_the_time_it_takes():
    report = []
    world = World(label="cost", n_trustees=5, threshold=3, n_voters=12, n_candidates=6)
    within(world, "election_create", world.tx_create(), report)
    world.create()
    world.make_sessions()
    many = [VoterKey(scalar(f"cost-many-{i}")) for i in range(roll_module_max_add())]
    within(world, "roll_add (200)", world.tx_roll_add(many), report)
    within(world, "dkg_precommit", world.tx_precommit(1), report)
    world.precommit()
    within(world, "dkg_commit", world.tx_commit(1), report)
    world.block([world.tx_commit(i) for i in range(1, 6)])
    within(world, "dkg_shares", world.tx_shares(1), report)
    world.block([world.tx_shares(i) for i in range(1, 6)])
    world.receive_all()
    boxes = world.sessions[0].shares().boxes
    complaint = make_complaint(world.eid, 2, 1, world.transport_secrets[1], boxes[0])
    within(world, "dkg_complaint", txs.dkg_complaint(CHAIN, world.eid, complaint, world.trustee_keys[1]), report)
    within(world, "dkg_ready", world.tx_ready(1), report)
    world.block([world.tx_ready(i) for i in range(1, 5)])
    within(world, "dkg_ready (the last)", world.tx_ready(5), report)
    world.block([world.tx_ready(5)])
    world.block([world.tx_roll_add()])
    within(world, "roll_seal", world.tx_roll_seal(), report)
    world.block([world.tx_roll_seal()])
    within(world, "ring_seed_share", world.tx_seed_share(1), report)
    world.block([world.tx_seed_share(1), world.tx_seed_share(2)])
    within(world, "ring_seed_share (the last)", world.tx_seed_share(3), report)
    world.block([world.tx_seed_share(3)])
    world.open()
    within(world, "ballot_cast (ranked, ring 4)", world.tx_ballot(0, (0, 1, 2, 3, 4, 5)), report)
    world.vote([(i % 6, (i + 1) % 6, (i + 2) % 6) for i in range(12)])
    world.close()
    within(world, "decrypt_share (12)", world.tx_decrypt(1), report)
    world.block([world.tx_decrypt(1), world.tx_decrypt(2)])
    within(world, "decrypt_share (12, the last)", world.tx_decrypt(3), report)

    pair = World(mode="pairwise", label="cost-pairwise", n_candidates=5, n_voters=8, ring_size=8).setup().open()
    within(pair, "ballot_cast (pairwise, 5 candidates, ring 8)", pair.tx_ballot(0, (0, 1, 2, 3, 4)), report)
    pair.vote([(0, 1, 2, 3, 4)] * 3)
    pair.close()
    pair.block([pair.tx_decrypt(1)])
    within(pair, "decrypt_share (pairwise, the last)", pair.tx_decrypt(2), report)
    print("\n".join(report))


def roll_module_max_add():
    return handlers.MAX_ROLL_ADD if hasattr(handlers, "MAX_ROLL_ADD") else schema.MAX_ROLL_ADD


def test_a_full_block_of_ballots_stays_inside_the_stated_time():
    limit = 300
    world = World(label="cost-block", n_voters=40, ring_size=8)
    world.genesis = Genesis(CHAIN, GENESIS_TIME, world.validators, (world.admin.public_key,), ChainParams(max_block_cost=limit))
    world.app = world.new_app()
    world.setup().open()
    assert world.app.max_block_cost == limit
    ballots = [world.tx_ballot(i, (i % 4, (i + 1) % 4)) for i in range(40)]
    each = world.app.tx_cost(ballots[0])
    assert each * len(ballots) > limit  # more than fits
    block = world.block(ballots, strict=False)
    assert len(block.txs) == limit // each and world.app.block_cost(block.txs) <= limit
    assert queries.ballot_count(world.state, world.eid) == len(block.txs)
    # a second node, with nothing cached, executes that block
    node = world.new_app()
    for earlier in world.blocks[:-1]:
        node.apply_block(earlier)
    cold()
    start = time.process_time()
    node.apply_block(block)
    spent = (time.process_time() - start) * 1000
    assert node.state_root == world.app.state_root
    assert spent <= MS_PER_UNIT * limit, f"{spent:.0f} ms for a block of {limit} units"


def test_the_largest_roll_is_sealed_and_assigned_inside_its_cost():
    """20,000 keys, the most a roll holds: the seal's digest and the ring assignment, from encodings.

    The encodings here are not curve points at all, which also shows that neither step decodes one.
    """
    election = hashlib.sha256(b"review-largest-roll").digest()
    keys = [bytes([2 + i % 2]) + hashlib.sha256(i.to_bytes(4, "big")).digest() for i in range(schema.MAX_ROLL_KEYS)]
    assert len(keys) == 20_000
    start = time.process_time()
    digest = schema.roll_digest_of(keys)
    sealed_ms = (time.process_time() - start) * 1000
    start = time.process_time()
    rings = schema.rings_of(election, keys, 256, digest)
    rings_ms = (time.process_time() - start) * 1000
    assert sum(len(ring) for ring in rings) == 20_000 and {len(ring) for ring in rings} <= set(range(128, 512))
    # what roll_seal and the ring_seed_share that makes the seed declare for the roll itself
    assert sealed_ms <= MS_PER_UNIT * (20_000 // 100), f"{sealed_ms:.0f} ms"
    assert rings_ms <= MS_PER_UNIT * (20_000 // 80), f"{rings_ms:.0f} ms"


@pytest.mark.slow
@pytest.mark.parametrize("mode,candidates", [("encrypted_ranking", 64), ("pairwise", 10)])
def test_the_largest_ballots_stay_inside_their_cost(mode, candidates):
    """A ring of 256 and the most candidates a mode allows: the most expensive ballot of an ordinary election."""
    report = []
    world = World(mode=mode, label="cost-largest-" + mode, n_candidates=candidates, n_voters=256, ring_size=256)
    world.create().run_dkg()
    world.block([world.tx_roll_add(world.voters[:200]), world.tx_roll_add(world.voters[200:])])
    world.block([world.tx_roll_seal()])
    world.run_seed()
    world.open()
    assert queries.ring_sizes(world.state, world.eid) == (256,)
    ballot = world.tx_ballot(0, tuple(range(candidates)))
    within(world, f"ballot_cast ({mode}, {candidates} candidates, ring 256)", ballot, report)
    assert world.app.tx_cost(ballot) <= world.app.max_block_cost  # it fits a default block
    print("\n".join(report))


HOSTILE = (
    None, True, 0, -1, 2**53 - 1, "", "00" * 32, "zz" * 32, [], {}, [[]], {"s": None}, {"s": 5}, {"s": {}},
    {"s": [0] * 5000}, {"signature": {"s": "x" * 3000}}, {"points": 7}, {"points": {"a": 1}}, [1, 2, 3] * 400,
)  # fmt: skip


def test_the_cost_of_a_transaction_never_raises_and_is_never_less_than_one():
    world = World(label="cost-hostile").setup().open()
    known, unknown = world.eid.hex(), "ab" * 32
    fields = ("ballot", "batch", "commitment", "shares", "entries", "count", "complaint", "proof", "share", "config")
    seen = set()
    for tx_type in handlers.TX_TYPES if hasattr(handlers, "TX_TYPES") else sorted(world.app._handlers):
        for election in (known, unknown, None, 7, "short"):
            for value in HOSTILE:
                payloads = [{"election_id": election, name: value} for name in fields]
                payloads.append({"election_id": election, **{name: value for name in fields}})
                payloads.append({name: value for name in fields})
                for payload in payloads:
                    tx = unsigned_tx(CHAIN, tx_type, payload)
                    cost = world.app.tx_cost(tx)
                    assert isinstance(cost, int) and not isinstance(cost, bool) and cost >= 1
                    assert cost == world.app.tx_cost(tx)  # the same every time
                    seen.add(tx_type)
    assert len(seen) == 11


def test_the_cost_comes_from_committed_state_and_what_cannot_be_known_is_charged_in_full():
    world = World(label="cost-state")
    create = world.tx_create()
    world.make_sessions()
    # In the block that creates an election its ceremony may follow: nothing is known of it yet,
    # so those transactions are charged as the largest election there can be.
    before = world.app.tx_cost(world.tx_commit(1))
    assert world.app.tx_cost(create) < 20
    world.create()
    after = world.app.tx_cost(world.tx_commit(1))
    assert before > after >= 1
    # a ballot or a decryption part for an election that is not there is refused at once, and cheap
    other = World(label="cost-state-open").setup().open()
    ballot = other.tx_ballot(0, (0, 1, 2, 3))
    assert world.app.tx_cost(ballot) == 1 and other.app.tx_cost(ballot) > 5
    # a larger ring signature costs more, whatever ring it names
    payload = copy.deepcopy(ballot.payload)
    payload["ballot"]["signature"]["s"] = payload["ballot"]["signature"]["s"] * 20
    assert other.app.tx_cost(unsigned_tx(CHAIN, "ballot_cast", payload)) > other.app.tx_cost(ballot) + 50


def test_a_decryption_part_is_proved_once_however_others_cut_theirs(monkeypatch):
    """One trustee cutting its parts small must not make another trustee's transaction expensive.

    The handler still hands every deciding batch to ``decryption.combine_batches``, which verifies
    each of them again (nothing is combined on trust).  What keeps that cheap is that a claim that
    verified once is remembered by its digest, so the expensive proof check runs once per batch per
    process, not once per transaction that touches it.
    """
    world = World(label="cost-reverify", n_voters=6, ring_size=3).setup().open()
    world.vote([(0, 1, 2, 3)] * 6)
    world.close()
    for position in range(6):
        world.block([world.tx_decrypt(1, position, 1)])
    verifications = []
    proofs = []
    real_verify = decryption.verify_batch
    real_check = decryption._check_proof

    def counting_verify(election_id, key, bases, batch):
        verifications.append(batch.trustee)
        return real_verify(election_id, key, bases, batch)

    def counting_check(*args):
        proofs.append(1)
        return real_check(*args)

    monkeypatch.setattr(decryption, "verify_batch", counting_verify)
    monkeypatch.setattr(decryption, "_check_proof", counting_check)
    world.app.check_tx(world.tx_decrypt(2))
    monkeypatch.undo()
    assert len(verifications) > 1  # every deciding batch is still verified, the new one twice
    assert len(proofs) == 1, f"{len(proofs)} proof checks for one transaction"


def test_a_node_that_forgot_what_it_verified_reaches_the_same_state():
    """The memory of verified batches saves time only: a node without it computes the same chain."""
    world = World(label="cost-forget", n_voters=6, ring_size=3).setup().open()
    world.vote([(0, 1, 2, 3), (3, 2, 1, 0), (1, 0, 2, 3), (0, 1, 2, 3), (2, 1, 0, 3), (0, 2, 1, 3)])
    world.close()
    # the tie-break base and six ballots: one part each from trustee 1, then everything from trustee 2
    for position in range(7):
        world.block([world.tx_decrypt(1, position, 1)])
    world.block([world.tx_decrypt(2)])
    assert queries.result_json(world.state, world.eid)["result"] is not None  # the election was counted

    other = world.new_app()  # a second node that replays the same blocks and remembers nothing
    for block in world.blocks:
        decryption.forget_verified()
        other.apply_block(block)
    assert other.state.root() == world.state.root()
    assert queries.result_json(other.state, world.eid) == queries.result_json(world.state, world.eid)


# -- H. views ---------------------------------------------------------------------------------


def test_views_show_nothing_as_final_before_it_is():
    world = World(label="views").create()
    eid = world.eid

    def shown():
        return queries.election_json(world.state, eid, world.now)

    def result():
        return queries.result_json(world.state, eid)["result"]

    assert queries.get_election_key(world.state, eid) is None and result() is None
    world.make_sessions()
    world.precommit()
    world.block([world.tx_commit(i) for i in (1, 2, 3)])
    world.block([world.tx_shares(i) for i in (1, 2, 3)])
    world.receive_all()
    world.block([world.tx_ready(1), world.tx_ready(2)])
    # every commitment is public, so the key could be computed: it is not shown before every trustee has its share
    assert queries.get_election_key(world.state, eid) is None and shown()["election_key"] is None
    world.block([world.tx_ready(3)])
    assert shown()["election_key"] == queries.get_election_key(world.state, eid).to_hex()
    world.block([world.tx_roll_add()])
    assert shown()["roll_digest"] is None and queries.get_roll_digest(world.state, eid) is None
    world.block([world.tx_roll_seal()])
    world.block([world.tx_seed_share(1)])
    assert queries.get_ring_seed(world.state, eid) is None and queries.get_rings(world.state, eid) == ()
    assert shown()["status"] == "setup"
    world.block([world.tx_seed_share(2)])
    assert shown()["status"] == "ready"
    world.open()
    world.vote([(0, 1, 2, 3), (1, 0, 2, 3), (2, 0, 1, 3)])
    assert shown()["status"] == "open" and result() is None
    assert queries.get_decryption_bases(world.state, eid) == ()
    world.close()
    world.block([world.tx_decrypt(1)])
    # one trustee's parts are public; no result, and no status but "closed", until the threshold-th
    assert shown()["status"] == "closed" and result() is None
    assert queries.get_result(world.state, eid) is None
    world.block([world.tx_decrypt(3)])
    assert shown()["status"] == "tallied" and result() is not None
    stored = queries.get_result(world.state, eid)
    world.advance(2)
    assert queries.get_result(world.state, eid) == stored


def test_a_status_for_a_time_that_is_not_a_block_time_is_a_forecast():
    """``status_at`` answers for the time it is given.  Only a committed block's time makes the answer final:
    a caller that passes its own clock sees ``failed`` or ``closed`` before the chain has decided."""
    world = World(label="views-forecast").create().run_dkg()
    world.block([world.tx_roll_add()])
    world.block([world.tx_roll_seal()])
    world.block([world.tx_seed_share(1)])
    opens = world.config.opens_at_ms
    assert queries.get_status(world.state, world.eid, world.now) == "setup"
    assert queries.get_status(world.state, world.eid, opens) == "failed"  # a forecast: no block has that time
    assert world.meta()["status"] == "setup"
    world.block([world.tx_seed_share(2)])  # and the chain went another way
    assert queries.get_status(world.state, world.eid, opens) == "open"
