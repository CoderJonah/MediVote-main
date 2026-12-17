"""The chain audit's own copies of the chain's rules, compared with the chain's.

The audit package re-implements every hash, signature message and rule it
needs and imports nothing from ``medivote.chain`` or ``medivote.election``.
A copy that drifts would make honest elections fail to verify, or worse, so
each copy is compared here with the main code on random inputs.  The tests
of what the audit catches end to end are in
``tests/integration/test_audit_end_to_end.py``.
"""
import ast
import copy
import hashlib
import os
import random

import pytest

import medivote
from medivote.audit import (
    CHAIN_TRANSCRIPT_VERSION,
    VERDICT_FAILED,
    VERDICT_VERIFIED,
    ChainAuditReport,
    ChainTranscript,
    audit_chain,
    chain_audit,
    election_audit,
)
from medivote.chain import block as chain_block
from medivote.chain.block import Header, compute_tx_root
from medivote.chain.commit import PRECOMMIT, SIG_TAG_VOTE, Commit, CommitSig
from medivote.chain.commit import vote_sign_bytes as chain_vote_sign_bytes
from medivote.chain.genesis import Genesis
from medivote.chain.state import State, StateProof
from medivote.chain.tx import SIG_TAG_TX, signed_tx
from medivote.chain.validators import Validator, ValidatorSet
from medivote.codec import canonical_bytes
from medivote.crypto.group import base_mul
from medivote.crypto.sigs import SigningKey
from medivote.crypto.threshold import DkgCommitment, verify_partial
from medivote.election import schema
from medivote.errors import ValidationError
from medivote.protocol import beacon
from medivote.protocol import dkg as protocol_dkg

from .test_audit_support import RANKED, audit, fresh, genesis_obj, played, reseal, transactions, tx_at


def rng(label):
    return random.Random(label)


def rbytes(r, n=32):
    return bytes(r.getrandbits(8) for _ in range(n))


def key(label):
    return SigningKey(hashlib.sha256(b"test-audit-chain/" + label.encode()).digest())


ADMIN = key("admin").public_key


def some_genesis(r, n):
    validators = [Validator(key(f"v{r.getrandbits(32)}").public_key, r.randint(1, 50), f"node-{i}") for i in range(n)]
    admins = tuple(key(f"a{r.getrandbits(32)}").public_key for _ in range(r.randint(1, 3)))
    return Genesis(f"chain-{r.getrandbits(16)}", r.randint(1, 2**40), ValidatorSet(validators), admins)


# -- hashes and signature messages ------------------------------------------------------


def test_the_block_hash_is_the_chains():
    r = rng("header")
    for _ in range(50):
        header = Header(
            chain_id=f"chain-{r.getrandbits(20)}",
            height=r.randint(1, 2**40),
            time_ms=r.randint(0, 2**45),
            prev_hash=rbytes(r),
            tx_root=rbytes(r),
            state_root=rbytes(r),
            validators_hash=rbytes(r),
            proposer=rbytes(r),
            last_commit_hash=rbytes(r),
        )
        assert chain_audit.header_hash(header.to_obj()) == header.hash()
        assert set(header.to_obj()) == chain_audit._HEADER_KEYS


def test_the_commit_hash_and_the_vote_message_are_the_chains():
    r = rng("commit")
    assert chain_audit.commit_hash(None) == chain_block.commit_hash(None)
    assert chain_audit.SIG_TAG_VOTE == SIG_TAG_VOTE and chain_audit.VOTE_PRECOMMIT == PRECOMMIT
    for _ in range(30):
        height, round_, block_hash = r.randint(1, 2**40), r.randint(0, 1000), rbytes(r)
        chain_id = f"chain-{r.getrandbits(20)}"
        assert chain_audit.vote_sign_bytes(chain_id, height, round_, block_hash) == chain_vote_sign_bytes(
            chain_id, height, round_, PRECOMMIT, block_hash
        )
        signers = sorted(rbytes(r) for _ in range(r.randint(1, 5)))
        commit = Commit(height, round_, block_hash, tuple(CommitSig(signer, rbytes(r, 64)) for signer in signers))
        assert chain_audit.commit_hash(commit.to_obj()) == chain_block.commit_hash(commit)
        assert chain_audit.commit_hash(commit.to_obj()) != chain_audit.commit_hash(None)


def test_the_transaction_root_message_and_signature_are_the_chains():
    r = rng("tx")
    assert chain_audit.SIG_TAG_TX == SIG_TAG_TX
    assert chain_audit.tx_root([]) == compute_tx_root([])
    for count in range(1, 10):
        txs = [
            signed_tx("chain-x", "dkg_precommit", {"election_id": rbytes(r).hex(), "n": r.randint(0, 99)}, key(f"s{r.getrandbits(8)}"))
            for _ in range(count)
        ]
        objs = [tx.to_obj() for tx in txs]
        assert chain_audit.tx_root(objs) == compute_tx_root(txs)
        for tx, obj in zip(txs, objs):
            assert set(obj) == chain_audit._TX_KEYS
            assert chain_audit.tx_sign_bytes(obj) == tx.sign_bytes()
            assert chain_audit.tx_signature_valid(obj)
            for field, value in (("chain_id", "chain-y"), ("type", "dkg_commit"), ("payload", {}), ("signer", key("other").public_key.hex())):
                assert not chain_audit.tx_signature_valid({**obj, field: value}), field
            assert not chain_audit.tx_signature_valid({**obj, "signature": "00" * 64})
            assert not chain_audit.tx_signature_valid({**obj, "signature": None, "signer": None})


@pytest.mark.parametrize("bad", [None, [], "tx", {}, {"signer": "00" * 32, "signature": "00" * 64}])
def test_what_is_not_a_transaction_has_no_valid_signature_and_raises_nothing(bad):
    assert chain_audit.tx_signature_valid(bad) is False


def test_a_transaction_with_an_extra_field_or_an_unencodable_payload_is_not_signed():
    tx = signed_tx("chain-x", "roll_seal", {"n": 1}, key("signer")).to_obj()
    assert chain_audit.tx_signature_valid(tx)
    assert not chain_audit.tx_signature_valid({**tx, "extra": 1})
    assert not chain_audit.tx_signature_valid({**tx, "payload": {"n": 1.5}})
    assert not chain_audit.tx_signature_valid({**tx, "payload": {"n": object()}})


def test_the_genesis_and_validator_hashes_are_the_chains():
    r = rng("genesis")
    for n in (1, 2, 4, 7):
        genesis = some_genesis(r, n)
        obj = genesis.to_obj()
        assert chain_audit.genesis_hash(obj) == genesis.hash()
        assert chain_audit.validators_hash(obj["validators"]) == genesis.validators.digest()
        read = chain_audit._read_genesis(obj)
        assert read.chain_id == genesis.chain_id and read.total_power == genesis.validators.total_power
        assert read.validators == {v.public_key: v.power for v in genesis.validators.validators}
        assert read.admins == frozenset(genesis.admins)
        assert chain_audit._read_genesis(genesis.encode()).hash == genesis.hash()


def test_the_quorum_rule_is_the_chains():
    for total in range(1, 80):
        validators = ValidatorSet([Validator(key("q").public_key, total)])
        for power in range(0, total + 1):
            assert chain_audit.has_quorum(power, total) == (power >= validators.quorum_power), (power, total)
    r = rng("quorum")
    for _ in range(40):
        genesis = some_genesis(r, r.randint(1, 7))
        members = list(genesis.validators.validators)
        signers = [v for v in members if r.random() < 0.7]
        power = sum(v.power for v in signers)
        assert chain_audit.has_quorum(power, genesis.validators.total_power) == genesis.validators.has_quorum(
            v.public_key for v in signers
        )


# -- commits ----------------------------------------------------------------------------


def signed_commit(genesis, keys, height, block_hash, round_=0, order=None, chain_id=None):
    message = chain_vote_sign_bytes(chain_id or genesis.chain_id, height, round_, PRECOMMIT, block_hash)
    entries = [{"signature": k.sign(SIG_TAG_VOTE, message).hex(), "validator": k.public_key.hex()} for k in keys]
    entries.sort(key=lambda entry: entry["validator"])
    if order is not None:
        entries = order(entries)
    return {"block_hash": block_hash.hex(), "height": height, "round": round_, "signatures": entries}


def finalises(genesis, commit, height, block_hash):
    """The audit's answer, checked against the chain's for a commit the chain can decode."""
    read = chain_audit._read_genesis(genesis.to_obj())
    mine = chain_audit.commit_finalises(commit, read.chain_id, read.validators, read.total_power, height, block_hash)
    try:
        decoded = Commit.from_obj(commit)
    except Exception:
        decoded = None
    theirs = decoded is not None and chain_block.commit_finalises(decoded, genesis, height, block_hash)
    assert mine == theirs, (commit, mine, theirs)
    return mine


def equal_power_genesis(n, label="c"):
    keys = [key(f"{label}{i}") for i in range(n)]
    return Genesis("commit-chain", 1000, ValidatorSet([Validator(k.public_key, 1, f"n{i}") for i, k in enumerate(keys)]), (ADMIN,)), keys


@pytest.mark.parametrize("n, enough", [(1, 1), (2, 2), (3, 3), (4, 3), (6, 5), (7, 5)])
def test_a_commit_needs_strictly_more_than_two_thirds_of_the_power(n, enough):
    genesis, keys = equal_power_genesis(n)
    block_hash = hashlib.sha256(b"block").digest()
    assert finalises(genesis, signed_commit(genesis, keys[:enough], 5, block_hash), 5, block_hash)
    assert not finalises(genesis, signed_commit(genesis, keys[: enough - 1], 5, block_hash), 5, block_hash) or enough == 1
    if enough > 1:  # exactly two thirds (or less) is not enough
        assert 3 * (enough - 1) <= 2 * n


def test_exactly_two_thirds_of_the_power_is_not_a_commit():
    genesis, keys = equal_power_genesis(3)
    block_hash = hashlib.sha256(b"block").digest()
    assert not finalises(genesis, signed_commit(genesis, keys[:2], 5, block_hash), 5, block_hash)
    weighted = Genesis("commit-chain", 1000, ValidatorSet([Validator(keys[0].public_key, 4), Validator(keys[1].public_key, 2)]), (ADMIN,))
    assert not finalises(weighted, signed_commit(weighted, keys[:1], 5, block_hash), 5, block_hash)  # 4 of 6
    assert finalises(weighted, signed_commit(weighted, keys[:2], 5, block_hash), 5, block_hash)


def test_a_commit_counts_each_validator_once_and_only_validators():
    genesis, keys = equal_power_genesis(4)
    block_hash = hashlib.sha256(b"block").digest()
    good = signed_commit(genesis, keys[:3], 5, block_hash)
    assert finalises(genesis, good, 5, block_hash)
    twice = signed_commit(genesis, keys[:2], 5, block_hash, order=lambda e: [e[0], e[0], e[1]])
    assert not finalises(genesis, twice, 5, block_hash)
    unsorted = signed_commit(genesis, keys[:3], 5, block_hash, order=lambda e: [e[1], e[0], e[2]])
    assert not finalises(genesis, unsorted, 5, block_hash)
    outsider = signed_commit(genesis, [*keys[:2], key("outsider")], 5, block_hash)
    assert not finalises(genesis, outsider, 5, block_hash)
    only_outsiders = signed_commit(genesis, [key(f"o{i}") for i in range(4)], 5, block_hash)
    assert not finalises(genesis, only_outsiders, 5, block_hash)


def test_a_commit_is_for_one_chain_height_round_and_block():
    genesis, keys = equal_power_genesis(4)
    block_hash, other = hashlib.sha256(b"block").digest(), hashlib.sha256(b"other").digest()
    good = signed_commit(genesis, keys, 5, block_hash, round_=2)
    assert finalises(genesis, good, 5, block_hash)
    assert not finalises(genesis, good, 6, block_hash)
    assert not finalises(genesis, good, 5, other)
    assert not finalises(genesis, {**good, "round": 3}, 5, block_hash)  # signed for round 2
    assert not finalises(genesis, {**good, "height": 6}, 6, block_hash)
    assert not finalises(genesis, {**good, "block_hash": other.hex()}, 5, other)
    assert not finalises(genesis, signed_commit(genesis, keys, 5, block_hash, chain_id="other-chain"), 5, block_hash)
    one_bad = copy.deepcopy(good)
    one_bad["signatures"][0]["signature"] = "00" * 64
    assert not finalises(genesis, one_bad, 5, block_hash)  # three good signatures do not excuse a bad one


@pytest.mark.parametrize(
    "bad",
    [
        None,
        [],
        "commit",
        {},
        {"block_hash": "00" * 32, "height": 5, "round": 0, "signatures": []},
        {"block_hash": "00" * 32, "height": True, "round": 0, "signatures": [{}]},
        {"block_hash": "00" * 32, "height": 5, "round": -1, "signatures": [{}]},
        {"block_hash": "00" * 32, "height": 5, "round": 0, "signatures": [{"signature": 1, "validator": 2}]},
        {"block_hash": "00" * 32, "height": 5, "round": 0, "signatures": "x", "extra": 1},
    ],
)
def test_what_is_not_a_commit_finalises_nothing_and_raises_nothing(bad):
    genesis, _ = equal_power_genesis(1)
    read = chain_audit._read_genesis(genesis.to_obj())
    assert chain_audit.commit_finalises(bad, read.chain_id, read.validators, read.total_power, 5, bytes(32)) is False
    assert chain_audit.commit_finalises(bad, read.chain_id, read.validators, read.total_power, 1, bytes(32)) is False


# -- the genesis document ---------------------------------------------------------------


def test_a_genesis_the_audit_cannot_rely_on_is_refused():
    genesis, keys = equal_power_genesis(2)
    obj = genesis.to_obj()
    assert not isinstance(chain_audit._read_genesis(obj), str)
    weak = copy.deepcopy(obj)
    weak["validators"][0]["public_key"] = "01" + "00" * 31  # a point of small order: anyone signs for it
    twice = copy.deepcopy(obj)
    twice["validators"][1] = twice["validators"][0]
    powerless = copy.deepcopy(obj)
    powerless["validators"][0]["power"] = 0
    flag = copy.deepcopy(obj)
    flag["validators"][0]["power"] = True
    for bad in (weak, twice, powerless, flag, {**obj, "validators": []}, {**obj, "chain_id": ""}, {}, [], None, b"{ }", "text"):
        assert isinstance(chain_audit._read_genesis(bad), str), bad
    world, tobj = played(RANKED)
    for bad in (weak, twice, {}, None, b"junk"):
        report = audit_chain(ChainTranscript.from_obj(tobj), bad)
        assert report.verdict == VERDICT_FAILED and report.failed_names() == ("chain.genesis",)


# -- state proofs -----------------------------------------------------------------------


def test_a_state_proof_is_checked_as_the_chain_checks_it():
    r = rng("state")
    state = State()
    values = {f"election/{rbytes(r).hex()}/meta": {"n": i, "list": [i, "x"]} for i in range(9)}
    for name, value in values.items():
        state.set(name, value)
    root = state.root()
    for name, value in values.items():
        proof = state.proof(name)
        obj = proof.to_obj()
        assert set(obj) == chain_audit._PROOF_KEYS and StateProof.from_obj(obj).verify(root)
        assert chain_audit.verify_state_proof(obj, root, name) == (value,)
        assert chain_audit.verify_state_proof(obj, rbytes(r), name) is None
        assert chain_audit.verify_state_proof(obj, root, name + "x") is None
        other = next(k for k in values if k != name)
        assert chain_audit.verify_state_proof({**obj, "key": other}, root, other) is None
        assert chain_audit.verify_state_proof({**obj, "value": canonical_bytes({"n": 99}).hex()}, root, name) is None
        assert chain_audit.verify_state_proof({**obj, "index": obj["index"] + 1}, root, name) is None
        assert chain_audit.verify_state_proof({**obj, "size": obj["size"] + 1}, root, name) is None
        for junk in (None, [], {**obj, "extra": 1}, {**obj, "path": "x"}, {**obj, "value": 5}, {**obj, "index": True}):
            assert chain_audit.verify_state_proof(junk, root, name) is None


def test_the_state_keys_are_the_chains():
    election = hashlib.sha256(b"e").digest()
    assert chain_audit.state_key(election, "meta") == schema.k_meta(election)
    assert chain_audit.state_key(election, "result") == schema.k_result(election)


# -- the election's rules ---------------------------------------------------------------


def test_the_transaction_names_limits_and_deadlines_are_the_chains():
    assert chain_audit.DEFAULT_DEADLINES == {
        "ceremony": schema.CEREMONY_DEADLINE_BLOCKS,
        "decryption": schema.DECRYPTION_DEADLINE_BLOCKS,
        "ring_seed": schema.RING_SEED_DEADLINE_BLOCKS,
    }
    assert chain_audit.MAX_ROLL_ADD == schema.MAX_ROLL_ADD
    mine = {
        chain_audit.T_CREATE: schema.TX_ELECTION_CREATE,
        chain_audit.T_PRECOMMIT: schema.TX_DKG_PRECOMMIT,
        chain_audit.T_COMMIT: schema.TX_DKG_COMMIT,
        chain_audit.T_SHARES: schema.TX_DKG_SHARES,
        chain_audit.T_COMPLAINT: schema.TX_DKG_COMPLAINT,
        chain_audit.T_READY: schema.TX_DKG_READY,
        chain_audit.T_ROLL_ADD: schema.TX_ROLL_ADD,
        chain_audit.T_ROLL_SEAL: schema.TX_ROLL_SEAL,
        chain_audit.T_SEED: schema.TX_RING_SEED_SHARE,
        chain_audit.T_BALLOT: schema.TX_BALLOT_CAST,
        chain_audit.T_DECRYPT: schema.TX_DECRYPT_SHARE,
    }
    assert all(a == b for a, b in mine.items())
    assert set(mine) == set(schema.TX_TYPES)  # every election transaction type is known to the audit
    assert (chain_audit.STATUS_SETUP, chain_audit.STATUS_CLOSED, chain_audit.STATUS_TALLIED, chain_audit.STATUS_FAILED) == (
        schema.STATUS_SETUP, schema.STATUS_CLOSED, schema.STATUS_TALLIED, schema.STATUS_FAILED,
    )  # fmt: skip


def test_the_payload_keys_are_those_of_real_transactions():
    _, obj = played(RANKED)
    seen = set()
    for record in obj["blocks"]:
        for tx in record["block"]["txs"]:
            if tx["type"] in chain_audit._PAYLOAD_KEYS:
                assert set(tx["payload"]) == chain_audit._PAYLOAD_KEYS[tx["type"]], tx["type"]
                seen.add(tx["type"])
    assert seen == set(chain_audit._PAYLOAD_KEYS) - {chain_audit.T_COMPLAINT}


def test_the_ceremony_and_ring_seed_derivations_are_the_protocols():
    r = rng("derive")
    world, obj = played(RANKED)
    commitments = [DkgCommitment.from_obj(tx_at(obj, where)["payload"]["commitment"]) for where in transactions(obj, "dkg_commit")]
    assert election_audit.TAG_COMMITMENT_HASH == protocol_dkg.TAG_COMMITMENT_HASH
    for _ in range(12):
        election, salt, digest = rbytes(r), rbytes(r), rbytes(r)
        commitment = r.choice(commitments)
        assert election_audit.commitment_hash(election, salt, commitment) == protocol_dkg.commitment_hash(election, commitment, salt)
        assert election_audit.share_proof_base(election) == beacon.share_proof_base(election)
        assert election_audit.ring_seed_base(election, digest) == beacon.ring_seed_base(election, digest)
        shared = beacon.ring_seed_base(rbytes(r), digest)  # any point other than the identity
        assert election_audit.ring_seed_from_point(election, shared) == beacon.ring_seed_from(election, shared)
        # The context is private to the protocol module: a proof made there must verify with the audit's.
        share = r.randrange(1, 2**250)
        trustee = r.randint(1, 9)
        ready = beacon.ready_proof(election, trustee, share)
        base = election_audit.share_proof_base(election)
        context = election_audit.beacon_context(election_audit.PURPOSE_READY, election, base)
        vk = base_mul(share)
        assert verify_partial(vk, base, ready, context)
        assert not verify_partial(vk, base, ready, election_audit.beacon_context(election_audit.PURPOSE_RING_SEED, election, base))
        seed_base = election_audit.ring_seed_base(election, digest)
        part = beacon.ring_seed_share(election, digest, trustee, share)
        assert verify_partial(vk, seed_base, part, election_audit.beacon_context(election_audit.PURPOSE_RING_SEED, election, seed_base))


# -- chain rules, with validators who sign anything ----------------------------------------


def expect(obj, world, *names):
    report = audit(obj, world)
    assert report.verdict == VERDICT_FAILED, report.summary()
    for name in names:
        assert name in report.failed_names(), report.summary()
    return report


def test_block_times_must_increase():
    world, obj = fresh(RANKED)
    obj["blocks"][3]["block"]["header"]["time_ms"] = obj["blocks"][2]["block"]["header"]["time_ms"]
    assert "time of block 4" in expect(reseal(obj, world), world, "chain.links").check("chain.links").detail


def test_the_validator_set_never_changes():
    world, obj = fresh(RANKED)
    obj["blocks"][2]["block"]["header"]["validators_hash"] = "11" * 32
    assert "another validator set" in expect(reseal(obj, world), world, "chain.links").check("chain.links").detail


def test_heights_count_from_one_without_a_gap():
    world, obj = fresh(RANKED)
    obj["blocks"][4]["block"]["header"]["height"] = 9
    assert "says it has height 9" in expect(reseal(obj, world), world, "chain.links").check("chain.links").detail


def test_the_first_block_extends_the_genesis_and_carries_no_commit():
    world, obj = fresh(RANKED)
    obj["blocks"][0]["block"]["header"]["prev_hash"] = "22" * 32
    assert "does not extend the genesis document" in expect(obj, world, "chain.links").check("chain.links").detail
    world, obj = fresh(RANKED)
    obj["blocks"][0]["block"]["last_commit"] = obj["blocks"][0]["commit"]
    assert "block 1" in expect(obj, world, "chain.commits").check("chain.commits").detail


def test_the_last_commit_inside_a_block_must_be_a_commit_for_the_block_before():
    world, obj = fresh(RANKED)
    block = obj["blocks"][5]["block"]
    block["last_commit"] = obj["blocks"][3]["commit"]  # a real commit, for another block
    report = expect(obj, world, "chain.commits")
    assert "last commit" in report.check("chain.commits").detail


def test_a_transaction_of_another_chain_is_not_counted_as_signed_here():
    world, obj = fresh(RANKED)
    where = transactions(obj, "roll_seal")[0]
    tx = tx_at(obj, where)
    obj["blocks"][where[0]]["block"]["txs"][where[1]] = signed_tx("another-chain", tx["type"], tx["payload"], world.registrar).to_obj()
    report = expect(reseal(obj, world), world, "chain.tx_signatures")
    assert "another chain" in report.check("chain.tx_signatures").detail


def test_a_transcript_without_blocks_or_about_another_election_proves_nothing():
    world, obj = fresh(RANKED)
    empty = ChainTranscript(election_id=world.eid, blocks=())
    assert audit_chain(empty, genesis_obj(world)).failed_names() == ("chain.links",)
    obj["election_id"] = "ab" * 32
    report = audit(obj, world)
    assert not report.ok and report.outcome is None and report.recomputed is None


# -- the transcript file ----------------------------------------------------------------


def test_a_chain_transcript_round_trips_and_is_canonical():
    world, obj = played(RANKED)
    transcript = ChainTranscript.from_obj(obj)
    data = transcript.encode()
    assert data == canonical_bytes(obj) and ChainTranscript.decode(data) == transcript
    assert obj["version"] == CHAIN_TRANSCRIPT_VERSION == 2
    with pytest.raises(ValidationError, match="not canonical JSON"):
        ChainTranscript.decode(data + b"\n")
    with pytest.raises(ValidationError, match="not canonical JSON"):
        ChainTranscript.decode(data, max_bytes=len(data) - 1)


def test_a_version_1_file_is_refused_with_what_to_do_about_it():
    with pytest.raises(ValidationError, match="version 1 transcript.*medivote audit export"):
        ChainTranscript.from_obj({"version": 1, "config": {}})


@pytest.mark.parametrize(
    "change",
    [
        lambda o: o.pop("meta_proof"),
        lambda o: o.update(extra=1),
        lambda o: o.update(version=3),
        lambda o: o.update(version=True),
        lambda o: o.update(version="2"),
        lambda o: o.update(version=2.0) if False else o.update(version=None),
        lambda o: o.update(election_id="AB" * 32),
        lambda o: o.update(election_id="ab" * 31),
        lambda o: o.update(election_id=5),
        lambda o: o.update(blocks={}),
        lambda o: o.update(blocks=[*o["blocks"], "x"]),
        lambda o: o.update(blocks=[{"block": o["blocks"][0]["block"]}]),
        lambda o: o.update(blocks=[{"block": {"header": {}}, "commit": {}}]),
        lambda o: o.update(blocks=[{**o["blocks"][0], "extra": 1}]),
        lambda o: o.update(meta_proof=[]),
        lambda o: o.update(result_proof={"key": "x"}),
    ],
)
def test_a_malformed_chain_transcript_is_refused(change):
    _, obj = fresh(RANKED)
    change(obj)
    with pytest.raises(ValidationError):
        ChainTranscript.from_obj(obj)


@pytest.mark.parametrize("bad", [None, [], "x", 5, {}, {"version": 2}])
def test_what_is_not_an_object_is_not_a_transcript(bad):
    with pytest.raises(ValidationError):
        ChainTranscript.from_obj(bad)


def test_a_transcript_that_cannot_be_encoded_says_so():
    with pytest.raises(ValidationError):
        ChainTranscript(election_id=b"short", blocks=()).encode()
    with pytest.raises(ValidationError):
        ChainTranscript(election_id=bytes(32), blocks=[]).encode()
    with pytest.raises(ValidationError):
        ChainTranscript(election_id=bytes(32), blocks=({"block": 1.5},)).encode()


# -- hostile input ----------------------------------------------------------------------

JUNK = (None, True, 0, -1, 2**70, "", "zz", "00" * 32, [], [[]], {}, {"a": 1}, [None] * 3)


def paths(node, prefix=()):
    """Every position in a JSON value, containers included."""
    found = [prefix]
    if isinstance(node, dict):
        for name, value in node.items():
            found.extend(paths(value, prefix + (name,)))
    elif isinstance(node, list):
        for position, value in enumerate(node):
            found.extend(paths(value, prefix + (position,)))
    return found


def mutate_and_audit(seed, rounds):
    world, base = played(RANKED)
    genesis = genesis_obj(world)
    r = rng(seed)
    every = [path for path in paths(base) if path]
    for _ in range(rounds):
        obj = copy.deepcopy(base)
        path = r.choice(every)
        node = obj
        for step in path[:-1]:
            node = node[step]
        junk = r.choice(JUNK)
        if node[path[-1]] == junk:
            continue
        node[path[-1]] = junk
        try:
            transcript = ChainTranscript.from_obj(obj)
        except ValidationError:
            continue  # refused at the door
        report = audit_chain(transcript, genesis)  # must not raise
        assert isinstance(report, ChainAuditReport)
        assert report.verdict != VERDICT_VERIFIED, (path, junk)


def test_junk_anywhere_in_a_transcript_never_raises_and_never_verifies():
    mutate_and_audit("junk", 120)


@pytest.mark.slow
def test_junk_anywhere_in_a_transcript_never_raises_and_never_verifies_at_length():
    mutate_and_audit("junk-long", 2500)


@pytest.mark.parametrize("bad", [None, 5, "x", {}, object()])
def test_audit_chain_reports_what_is_not_a_transcript(bad):
    world, _ = played(RANKED)
    report = audit_chain(bad, genesis_obj(world))
    assert report.verdict == VERDICT_FAILED and report.failed_names() == ("chain.links",)


def test_the_honest_transcript_verifies_and_reports_itself():
    world, obj = played(RANKED)
    report = audit(obj, world)
    assert report.verdict == VERDICT_VERIFIED and report.ok and report.failures() == () and report.failed_areas() == ()
    out = report.to_obj()
    assert set(out) == {
        "checks", "election_id", "failure_reason", "finished_height", "genesis_hash", "height", "outcome",
        "published", "recomputed", "scope", "verdict",
    }  # fmt: skip  (round 6 added genesis_hash and scope)
    assert out["genesis_hash"] == world.genesis.hash().hex() and out["scope"] is None
    assert canonical_bytes(out)  # nothing in a report is outside canonical JSON
    lines = report.summary().splitlines()
    # verdict, genesis (round 6: which genesis document the verdict is under), election, then the checks
    assert lines[0] == "verdict: verified" and len(lines) == len(report.checks) + 3
    assert lines[1] == "genesis: " + world.genesis.hash().hex() and lines[2].startswith("election: tallied")
    assert report.check("chain.commits").passed and report.check("no.such.check") is None


# -- the boundary -----------------------------------------------------------------------

PACKAGE_ROOT = os.path.dirname(os.path.abspath(medivote.__file__))
FORBIDDEN = ("medivote.chain", "medivote.election", "medivote.node", "medivote.cli", "medivote.api")


def module_file(name):
    base = os.path.join(os.path.dirname(PACKAGE_ROOT), *name.split("."))
    for candidate in (base + ".py", os.path.join(base, "__init__.py")):
        if os.path.isfile(candidate):
            return candidate
    return None


def imports_of(name):
    """The ``medivote`` modules that module ``name`` imports, by reading its source."""
    path = module_file(name)
    package = name if path.endswith("__init__.py") else name.rpartition(".")[0]
    with open(path, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                parts = package.split(".")
                parts = parts[: len(parts) - (node.level - 1)]
                base = ".".join(parts + ([node.module] if node.module else []))
            else:
                base = node.module or ""
            found.add(base)
            found.update(f"{base}.{alias.name}" for alias in node.names)
    return {item for item in found if item.split(".")[0] == "medivote" and module_file(item)}


def closure(start):
    seen, todo = set(), list(start)
    while todo:
        name = todo.pop()
        parts = name.split(".")
        for depth in range(1, len(parts) + 1):  # importing a.b.c runs a and a.b first
            ancestor = ".".join(parts[:depth])
            if ancestor not in seen and module_file(ancestor):
                seen.add(ancestor)
                todo.extend(imports_of(ancestor))
    return seen


def test_the_audit_package_imports_nothing_of_the_chain_or_the_election_code_even_indirectly():
    start = [
        "medivote.audit." + name[:-3]
        for name in sorted(os.listdir(os.path.join(PACKAGE_ROOT, "audit")))
        if name.endswith(".py") and name != "__init__.py"
    ] + ["medivote.audit"]
    assert len(start) >= 4
    reached = closure(start)
    assert "medivote.crypto.sigs" in reached and "medivote.tally" in reached  # the walk does walk
    offending = sorted(name for name in reached if name.startswith(FORBIDDEN))
    assert offending == []


def test_the_walk_would_see_a_forbidden_import():
    assert any(name.startswith("medivote.chain") for name in closure(["medivote.election.export"]))
    assert "medivote.audit.chain_audit" in closure(["medivote.election.export"])
