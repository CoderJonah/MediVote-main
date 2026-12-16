"""``medivote.election.export``: the transcript of an election from blocks alone."""
import hashlib
import json
import os

import pytest

from medivote.audit import ChainTranscript, audit_chain
from medivote.chain.commit import PRECOMMIT, SIG_TAG_VOTE, Commit, CommitSig, vote_sign_bytes
from medivote.chain.state import StateProof
from medivote.election import queries
from medivote.election.export import export_election, export_election_from_store
from medivote.errors import ChainError, MediVoteError, ValidationError

from .test_audit_support import PAIRWISE, RANKED, RANKINGS, StoredWorld, genesis_obj, play, played


def tree(directory):
    found = {}
    for root, _, names in os.walk(directory):
        for name in names:
            path = os.path.join(root, name)
            with open(path, "rb") as handle:
                data = handle.read()
            found[os.path.relpath(path, directory)] = (len(data), os.stat(path).st_mtime_ns, hashlib.sha256(data).hexdigest())
    return found


def proven(proof):
    return json.loads(bytes.fromhex(proof["value"]))


@pytest.mark.parametrize("mode", [RANKED, PAIRWISE])
def test_the_transcript_is_every_block_and_commit_up_to_the_tally(mode):
    world, obj = played(mode)
    transcript = ChainTranscript.from_obj(obj)
    assert transcript.election_id == world.eid
    assert [record["block"] for record in transcript.blocks] == [block.to_obj() for block in world.blocks]
    assert [record["commit"] for record in transcript.blocks] == [commit.to_obj() for commit in world.commits]
    assert ChainTranscript.decode(transcript.encode()) == transcript


def test_the_proofs_are_of_the_chain_state_under_the_last_signed_header():
    world, obj = played(RANKED)
    root = world.blocks[-1].header.state_root
    meta, result = StateProof.from_obj(obj["meta_proof"]), StateProof.from_obj(obj["result_proof"])
    assert meta.verify(root) and result.verify(root)
    assert meta.key == f"election/{world.eid.hex()}/meta" and result.key == f"election/{world.eid.hex()}/result"
    assert proven(obj["meta_proof"]) == queries.get_meta(world.state, world.eid)
    assert proven(obj["result_proof"]) == queries.get_result(world.state, world.eid)


def test_a_block_store_is_read_without_changing_a_byte_of_it(tmp_path):
    world, obj = played(RANKED)
    directory = world.write_store(str(tmp_path / "blocks"))
    before = tree(directory)
    transcript = export_election_from_store(directory, world.genesis, world.eid)
    assert transcript.to_obj() == obj
    assert tree(directory) == before and sorted(os.listdir(tmp_path)) == ["blocks"]


def test_a_store_that_is_not_there_is_an_error_and_is_not_created(tmp_path):
    world, _ = played(RANKED)
    with pytest.raises(MediVoteError):
        export_election_from_store(str(tmp_path / "nothing"), world.genesis, world.eid)
    assert os.listdir(tmp_path) == []


def test_reading_stops_at_the_block_that_finished_the_election():
    world = play(RANKED, label="export-longer")
    finished = len(world.blocks)
    world.advance(3)
    taken = []

    def source():
        for pair in world.pairs():
            taken.append(pair[0].header.height)
            yield pair

    transcript = export_election(source(), world.genesis, world.eid)
    assert len(transcript.blocks) == finished and taken == list(range(1, finished + 1))
    root = world.blocks[finished - 1].header.state_root
    assert StateProof.from_obj(transcript.result_proof).verify(root)
    assert audit_chain(transcript, genesis_obj(world)).ok


def test_an_unfinished_election_is_exported_to_the_last_block_without_a_result():
    world = StoredWorld(label="export-open")
    world.setup().open().vote(RANKINGS)
    transcript = world.export()
    assert len(transcript.blocks) == len(world.blocks) and transcript.result_proof is None
    assert proven(transcript.meta_proof)["status"] == "setup"


def test_a_failed_election_ends_at_the_block_that_failed_it_and_has_no_result():
    world = StoredWorld(label="export-failed")
    world.create().open()
    failed_at = len(world.blocks)
    world.advance(2)
    transcript = world.export()
    assert len(transcript.blocks) == failed_at and transcript.result_proof is None
    assert proven(transcript.meta_proof)["failure"]["reason"] == "not_ready"


def test_blocks_that_do_not_hold_the_election_are_refused():
    world, _ = played(RANKED)
    with pytest.raises(ValidationError, match="do not hold election"):
        export_election(world.pairs(), world.genesis, bytes(32))
    with pytest.raises(ValidationError, match="do not hold election"):
        export_election([], world.genesis, world.eid)


@pytest.mark.parametrize("bad", [b"", bytes(31), "ab" * 32, None, 7])
def test_a_malformed_election_id_is_refused(bad):
    world, _ = played(RANKED)
    with pytest.raises(MediVoteError):
        export_election(world.pairs(), world.genesis, bad)


def test_the_genesis_must_be_a_genesis():
    world, _ = played(RANKED)
    with pytest.raises(ValidationError, match="genesis"):
        export_election(world.pairs(), genesis_obj(world), world.eid)


def test_blocks_out_of_sequence_are_refused():
    world, _ = played(RANKED)
    pairs = world.pairs()
    with pytest.raises(ChainError, match="expected block 3, got block 4"):
        export_election(pairs[:2] + pairs[3:], world.genesis, world.eid)
    with pytest.raises(ChainError, match="expected block 1, got block 2"):
        export_election(pairs[1:], world.genesis, world.eid)
    with pytest.raises(ChainError, match="expected block 3, got block 2"):
        export_election(pairs[:2] + pairs[1:], world.genesis, world.eid)


def test_a_block_without_a_commit_that_makes_it_final_is_refused():
    world, _ = played(RANKED)
    pairs = world.pairs()
    block = pairs[2][0]
    message = vote_sign_bytes(world.chain, block.header.height, 0, PRECOMMIT, block.hash())
    by_stranger = Commit(
        block.header.height, 0, block.hash(), (CommitSig(world.stranger.public_key, world.stranger.sign(SIG_TAG_VOTE, message)),)
    )
    for commit in (by_stranger, pairs[1][1], pairs[3][1]):
        with pytest.raises(ChainError, match="commit of block 3 does not make it final"):
            export_election(pairs[:2] + [(block, commit)] + pairs[3:], world.genesis, world.eid)


def test_what_is_not_a_block_and_a_commit_is_refused():
    world, _ = played(RANKED)
    pairs = world.pairs()
    for bad in ((pairs[0][0].to_obj(), pairs[0][1]), (pairs[0][0], None), (pairs[0][1], pairs[0][0])):
        with pytest.raises(ChainError, match="pairs"):
            export_election([bad], world.genesis, world.eid)


def test_blocks_of_another_chain_are_refused():
    world, _ = played(RANKED)
    other = StoredWorld(label="export-other", chain="another-chain")
    with pytest.raises(ChainError):
        export_election(world.pairs(), other.genesis, world.eid)


def test_the_exporter_reads_no_state_but_what_the_blocks_produce():
    """Two exports of the same blocks are the same bytes, with or without the node's objects around."""
    world, obj = played(RANKED)
    again = export_election(iter(world.pairs()), world.genesis, world.eid)
    assert again.encode() == ChainTranscript.from_obj(obj).encode()
