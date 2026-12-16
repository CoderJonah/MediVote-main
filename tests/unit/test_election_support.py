"""Shared material for the election tests: a small world that drives a chain.

Nothing in this file is a test.  ``World`` holds one chain application with
the election handlers installed, the keys of every role, and helpers that
build and apply blocks with increasing times.  No consensus is involved: one
validator signs every block's commit, which is all ``ChainApp`` asks for.
"""

import hashlib

from medivote.chain.app import ChainApp
from medivote.chain.commit import PRECOMMIT, SIG_TAG_VOTE, Commit, CommitSig, vote_sign_bytes
from medivote.chain.genesis import Genesis
from medivote.chain.validators import Validator, ValidatorSet
from medivote.crypto import shamir
from medivote.crypto.group import N, base_mul
from medivote.crypto.sigs import SigningKey
from medivote.election import install, queries, txs
from medivote.errors import ValidationError
from medivote.protocol import beacon
from medivote.protocol.decryption import make_batch
from medivote.protocol.dkg import TrusteeSession
from medivote.protocol.election import ElectionConfig, TrusteeInfo
from medivote.protocol.roll import roll_digest
from medivote.protocol.voter import VoterKey, cast_ballot

CHAIN = "election-test"
GENESIS_TIME = 1_800_000_000_000
STEP_MS = 1000


def key(label):
    """The same signing key for the same label in every run."""
    return SigningKey(hashlib.sha256(b"medivote-election-test:" + label.encode()).digest())


def scalar(label):
    """The same non-zero scalar for the same label in every run."""
    return int.from_bytes(hashlib.sha256(b"medivote-election-scalar:" + label.encode()).digest(), "big") % (N - 1) + 1


class World:
    """One chain, one election definition, and every key needed to run it."""

    def __init__(
        self,
        mode="encrypted_ranking",
        rule=None,
        n_candidates=4,
        n_trustees=3,
        threshold=2,
        n_voters=5,
        ring_size=4,
        allow_truncation=None,
        opens_in=100_000,
        duration=100_000,
        label="w",
        chain=CHAIN,
    ):
        self.chain = chain
        self.validator = key("validator")
        self.admin = key("admin")
        self.stranger = key("stranger")
        self.registrar = key(label + "-registrar")
        self.trustee_keys = [key(f"{label}-trustee-{i}") for i in range(1, n_trustees + 1)]
        self.transport_secrets = [scalar(f"{label}-transport-{i}") for i in range(1, n_trustees + 1)]
        self.voters = [VoterKey(scalar(f"{label}-voter-{i}")) for i in range(n_voters)]
        self.validators = ValidatorSet([Validator(self.validator.public_key, 1, "v0")])
        self.genesis = Genesis(self.chain, GENESIS_TIME, self.validators, (self.admin.public_key,))
        if rule is None:
            rule = "condorcet_irv" if mode == "encrypted_ranking" else "schulze"
        if allow_truncation is None:
            allow_truncation = mode == "encrypted_ranking"
        self.config = ElectionConfig(
            chain_id=self.chain,
            title="Test election " + label,
            candidates=tuple(f"Candidate {i}" for i in range(n_candidates)),
            ballot_mode=mode,
            tally_rule=rule,
            allow_truncation=allow_truncation,
            opens_at_ms=GENESIS_TIME + opens_in,
            closes_at_ms=GENESIS_TIME + opens_in + duration,
            registrar=self.registrar.public_key,
            trustees=tuple(
                TrusteeInfo(f"Trustee {i}", self.trustee_keys[i - 1].public_key, base_mul(self.transport_secrets[i - 1]))
                for i in range(1, n_trustees + 1)
            ),
            threshold=threshold,
            ring_size=ring_size,
            nonce=hashlib.sha256(label.encode()).digest()[:16],
        )
        self.eid = self.config.election_id
        self.app = self.new_app()
        self.prev = None
        self.blocks = []
        self.sessions = []
        self.plain = []  # the rankings cast, in chain order

    # -- the chain -------------------------------------------------------------

    def new_app(self):
        app = ChainApp(self.genesis)
        install(app)
        return app

    @property
    def state(self):
        return self.app.state

    @property
    def now(self):
        return self.app.last_time_ms

    def build(self, candidates=(), time_ms=None, rejected=None):
        height = self.app.height + 1
        return self.app.build_block(
            height=height,
            time_ms=self.now + STEP_MS if time_ms is None else time_ms,
            prev_hash=self.genesis.hash() if self.prev is None else self.prev[0].hash(),
            proposer=self.validators.proposer(height, 0),
            last_commit=None if self.prev is None else self.prev[1],
            candidates=list(candidates),
            rejected=rejected,
        )

    def block(self, candidates=(), time_ms=None, strict=True):
        """Build and apply the next block.  With ``strict`` every candidate must be accepted."""
        rejected = []
        block = self.build(candidates, time_ms, rejected)
        if strict:
            assert rejected == [], f"{len(rejected)} transaction(s) rejected: {[tx.type for tx in rejected]}"
            assert len(block.txs) == len(candidates)
        self.app.apply_block(block)
        message = vote_sign_bytes(self.chain, block.header.height, 0, PRECOMMIT, block.hash())
        commit = Commit(
            block.header.height,
            0,
            block.hash(),
            (CommitSig(self.validator.public_key, self.validator.sign(SIG_TAG_VOTE, message)),),
        )
        self.prev = (block, commit)
        self.blocks.append(block)
        return block

    def status(self, time_ms=None):
        return queries.get_status(self.state, self.eid, self.now if time_ms is None else time_ms)

    def meta(self):
        return queries.get_meta(self.state, self.eid)

    # -- transactions of each phase ----------------------------------------------

    def tx_create(self, signer=None, config=None):
        return txs.election_create(config or self.config, signer or self.admin)

    def make_sessions(self):
        keys = [trustee.transport_key for trustee in self.config.trustees]
        self.sessions = [
            TrusteeSession(self.eid, self.config.threshold, keys, i, self.transport_secrets[i - 1])
            for i in range(1, len(keys) + 1)
        ]
        return self.sessions

    def tx_precommit(self, i, signer=None, commitment_hash=None):
        return txs.dkg_precommit(
            self.chain, self.eid, commitment_hash or self.sessions[i - 1].commit_hash, signer or self.trustee_keys[i - 1]
        )

    def tx_commit(self, i, signer=None, commitment=None, salt=None):
        return txs.dkg_commit(
            self.chain,
            self.eid,
            commitment or self.sessions[i - 1].commitment,
            salt or self.sessions[i - 1].commit_salt,
            signer or self.trustee_keys[i - 1],
        )

    def tx_shares(self, i, signer=None, shares=None):
        return txs.dkg_shares(self.chain, self.eid, shares or self.sessions[i - 1].shares(), signer or self.trustee_keys[i - 1])

    def ready_proof(self, i):
        """Trustee ``i``'s proof of its share.

        A session that has no final share yet (it has not received the
        ceremony) gets a well-formed proof that cannot verify, so that tests
        can build a ``dkg_ready`` that is refused before, or because of, its proof.
        """
        try:
            return self.sessions[i - 1].ready_proof()
        except ValidationError:
            return beacon.ready_proof(self.eid, i, scalar(f"no-share-{i}"))

    def tx_ready(self, i, signer=None, proof=None):
        return txs.dkg_ready(self.chain, self.eid, proof or self.ready_proof(i), signer or self.trustee_keys[i - 1])

    def tx_roll_add(self, voters=None, signer=None):
        chosen = self.voters if voters is None else voters
        return txs.roll_add(self.chain, self.eid, [v.registration(self.eid) for v in chosen], signer or self.registrar)

    def tx_roll_seal(self, signer=None, digest=None, count=None):
        roll = queries.get_roll(self.state, self.eid)
        return txs.roll_seal(
            self.chain,
            self.eid,
            roll_digest(roll) if digest is None else digest,
            len(roll) if count is None else count,
            signer or self.registrar,
        )

    def tx_seed_share(self, i, signer=None, partial=None):
        """Trustee ``i``'s part of the ring seed, for the digest the roll was sealed with."""
        if partial is None:
            digest = bytes.fromhex(self.meta()["roll_digest"])
            partial = self.sessions[i - 1].ring_seed_share(digest)
        return txs.ring_seed_share(self.chain, self.eid, partial, signer or self.trustee_keys[i - 1])

    def ballot(self, voter, ranking):
        key_ = queries.get_election_key(self.state, self.eid)
        rings = queries.get_rings(self.state, self.eid)
        return cast_ballot(self.config, key_, rings, self.voters[voter] if isinstance(voter, int) else voter, ranking)

    def tx_ballot(self, voter, ranking):
        return txs.ballot_cast(self.chain, self.ballot(voter, ranking))

    def tx_decrypt(self, i, first=0, count=None, signer=None):
        bases = queries.get_decryption_bases(self.state, self.eid)
        end = len(bases) if count is None else first + count
        batch = make_batch(self.eid, i, self.sessions[i - 1].final_share(), first, bases[first:end])
        return txs.decrypt_share(self.chain, self.eid, batch, signer or self.trustee_keys[i - 1])

    # -- whole phases ----------------------------------------------------------------

    def create(self):
        self.block([self.tx_create()])
        return self

    def precommit(self):
        """Every trustee's commitment hash, in one block (sessions are made if there are none)."""
        if not self.sessions:
            self.make_sessions()
        self.block([self.tx_precommit(i) for i in range(1, len(self.config.trustees) + 1)])
        return self

    def run_dkg(self):
        """Hashes, commitments, shares and every trustee's ``dkg_ready`` with its proof, one block each."""
        n = len(self.config.trustees)
        self.make_sessions()
        self.precommit()
        self.block([self.tx_commit(i) for i in range(1, n + 1)])
        self.block([self.tx_shares(i) for i in range(1, n + 1)])
        self.receive_all()
        self.block([self.tx_ready(i) for i in range(1, n + 1)])
        return self

    def receive_all(self):
        """Every trustee reads the ceremony from the chain; returns each one's complaints."""
        transcript = queries.get_dkg_transcript(self.state, self.eid)
        return [session.receive(transcript.commitments, transcript.shares) for session in self.sessions]

    def run_roll(self, seed=True):
        """The roll, its seal and (after a complete ceremony) the ring seed, so that the rings exist."""
        self.block([self.tx_roll_add()])
        self.block([self.tx_roll_seal()])
        if seed and self.meta()["dkg_complete"]:
            self.run_seed()
        return self

    def run_seed(self, trustees=None):
        """One block with the ring seed parts of ``trustees`` (by default the first ``threshold``)."""
        chosen = range(1, self.config.threshold + 1) if trustees is None else trustees
        self.block([self.tx_seed_share(i) for i in chosen])
        return self

    def expected_ring_seed(self, trustees=None):
        """The ring seed computed from the joint secret.  Tests only."""
        chosen = tuple(range(1, self.config.threshold + 1)) if trustees is None else tuple(trustees)
        digest = bytes.fromhex(self.meta()["roll_digest"])
        shared = beacon.ring_seed_base(self.eid, digest) * self.joint_secret(chosen)
        return beacon.ring_seed_from(self.eid, shared)

    def setup(self):
        return self.create().run_dkg().run_roll()

    def open(self):
        """An empty block at the opening time."""
        self.block(time_ms=self.config.opens_at_ms)
        return self

    def vote(self, rankings):
        """One block with voter ``i`` casting ``rankings[i]``."""
        self.block([self.tx_ballot(i, ranking) for i, ranking in enumerate(rankings)])
        self.plain.extend(tuple(r) for r in rankings)
        return self

    def close(self):
        self.block(time_ms=self.config.closes_at_ms)
        return self

    def advance(self, blocks):
        """``blocks`` empty blocks (for the deadlines, which are counted in blocks)."""
        for _ in range(blocks):
            self.block()
        return self

    def decrypt(self, trustees=(1, 2)):
        self.block([self.tx_decrypt(i) for i in trustees])
        return self

    def joint_secret(self, trustees=(1, 2)):
        """The election secret key, from the final shares.  Tests only."""
        return sum(
            shamir.lagrange_coefficient(i, list(trustees)) * self.sessions[i - 1].final_share() for i in trustees
        ) % N
