"""Shared material for the chain audit tests: a chain with real blocks and commits.

Nothing in this file is a test.  ``StoredWorld`` is the election tests'
``World`` that also keeps every commit, so its blocks can be written to a
block store and exported.  The helpers at the end are what an attacker who
controls the validators (and, where a test says so, a trustee or the
registrar) can do to a transcript: change a transaction, sign it again, and
seal the chain again so that every hash and commit fits.  A check that still
fails after that does not depend on the validators being honest.
"""

import copy
from functools import lru_cache

from medivote.audit import ChainTranscript
from medivote.chain.block import Header, commit_hash, compute_tx_root
from medivote.chain.commit import PRECOMMIT, SIG_TAG_VOTE, Commit, CommitSig, vote_sign_bytes
from medivote.chain.state import leaf_bytes
from medivote.chain.store import BlockStore
from medivote.chain.tx import Tx, signed_tx
from medivote.codec import canonical_bytes
from medivote.crypto.merkle import merkle_proof, merkle_root
from medivote.election.export import export_election

from tests.unit.test_election_support import World

RANKED = "encrypted_ranking"
PAIRWISE = "pairwise"
RANKINGS = ((0, 1, 2, 3), (1, 0, 2, 3), (1, 2, 0, 3), (2, 1, 0, 3), (1, 3, 2, 0))


class StoredWorld(World):
    """A ``World`` that keeps every block's commit."""

    def __init__(self, *args, **kwargs):
        self.commits = []
        super().__init__(*args, **kwargs)

    def block(self, candidates=(), time_ms=None, strict=True):
        block = super().block(candidates, time_ms, strict)
        self.commits.append(self.prev[1])
        return block

    def pairs(self):
        return list(zip(self.blocks, self.commits))

    def write_store(self, directory):
        store = BlockStore(directory, self.genesis)
        try:
            for block, commit in self.pairs():
                store.append(block, commit)
        finally:
            store.close()
        return directory

    def export(self):
        return export_election(self.pairs(), self.genesis, self.eid)


def play(mode=RANKED, label="audit", rankings=RANKINGS, **kwargs):
    """A whole election, from creation to the tally, on a chain of its own."""
    world = StoredWorld(mode=mode, label=label, **kwargs)
    world.setup().open().vote(rankings).close().decrypt()
    assert world.meta()["status"] == "tallied"
    return world


@lru_cache(maxsize=None)
def played(mode):
    """``(world, transcript object)`` of an honest election; treat both as read-only."""
    world = play(mode, label="audit-" + mode)
    return world, world.export().to_obj()


def fresh(mode):
    """``(world, a private copy of the transcript object)``."""
    world, obj = played(mode)
    return world, copy.deepcopy(obj)


def genesis_obj(world):
    return world.genesis.to_obj()


def transactions(obj, tx_type):
    """``(block position, transaction position)`` of every ``tx_type`` transaction, in chain order."""
    return [
        (b, t)
        for b, record in enumerate(obj["blocks"])
        for t, tx in enumerate(record["block"]["txs"])
        if tx["type"] == tx_type
    ]


def tx_at(obj, where):
    return obj["blocks"][where[0]]["block"]["txs"][where[1]]


def resign(obj, where, key):
    """Sign the transaction at ``where`` again with ``key`` (its payload was changed)."""
    tx = tx_at(obj, where)
    obj["blocks"][where[0]]["block"]["txs"][where[1]] = signed_tx(
        tx["chain_id"], tx["type"], tx["payload"], key
    ).to_obj()


def reseal(obj, world):
    """Make every hash and commit fit again, as validators who sign anything would."""
    prev_hash, prev_commit = world.genesis.hash(), None
    public = world.validator.public_key
    for record in obj["blocks"]:
        block = record["block"]
        header = block["header"]
        header["tx_root"] = compute_tx_root([Tx.from_obj(tx) for tx in block["txs"]]).hex()
        block["last_commit"] = prev_commit
        header["last_commit_hash"] = commit_hash(
            None if prev_commit is None else Commit.from_obj(prev_commit)
        ).hex()
        header["prev_hash"] = prev_hash.hex()
        block_hash = Header.from_obj(header).hash()
        message = vote_sign_bytes(world.chain, header["height"], 0, PRECOMMIT, block_hash)
        commit = Commit(
            header["height"],
            0,
            block_hash,
            (CommitSig(public, world.validator.sign(SIG_TAG_VOTE, message)),),
        ).to_obj()
        record["commit"] = commit
        prev_hash, prev_commit = block_hash, commit
    return obj


def proven_value(proof):
    """The value a state proof object carries, decoded."""
    import json

    return json.loads(bytes.fromhex(proof["value"]))


def forge_state(obj, world, meta=None, result=None):
    """Give the last block a state that holds exactly ``meta`` and ``result``, then reseal.

    What validators who sign anything can do to the chain's record of an
    election: the proofs verify, whatever the values say.
    """
    eid = world.eid.hex()
    pairs = []
    if meta is not None:
        pairs.append((f"election/{eid}/meta", "meta_proof", canonical_bytes(meta)))
    if result is not None:
        pairs.append((f"election/{eid}/result", "result_proof", canonical_bytes(result)))
    leaves = [leaf_bytes(key, value) for key, _, value in pairs]
    obj["blocks"][-1]["block"]["header"]["state_root"] = merkle_root(leaves).hex()
    obj["meta_proof"] = obj["result_proof"] = None
    for index, (key, name, value) in enumerate(pairs):
        obj[name] = {
            "index": index,
            "key": key,
            "path": [item.hex() for item in merkle_proof(leaves, index)],
            "size": len(leaves),
            "value": value.hex(),
        }
    return reseal(obj, world)


def audit(obj, world):
    from medivote.audit import audit_chain

    return audit_chain(ChainTranscript.from_obj(obj), genesis_obj(world))
