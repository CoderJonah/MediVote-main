"""A real election on a real chain, exported and audited; then every lie about it.

The chain is the election tests' ``World`` with its commits kept (real
blocks, real commits, a real state root in every header).  The honest
transcript must verify in both ballot modes, from a list of blocks and from
a block store on disk.

Every tampering test then changes one thing in the exported transcript and
checks that the audit fails *in the right area*.  Most of them tamper as an
attacker who controls the validators would: the changed transaction is
signed again where its sender is in on it, and the whole chain is sealed
again (``reseal``), so the chain checks pass and the lie has to be caught by
the check of its own area.  The tests that do not reseal show the chain
checks themselves.
"""

from __future__ import annotations

import pytest

from medivote.audit import ChainTranscript, audit_chain, chain_audit
from medivote.audit.election_audit import VERDICT_FAILED, VERDICT_INCOMPLETE, VERDICT_VERIFIED
from medivote.election import schema, txs
from medivote.election.export import export_election, export_election_from_store
from medivote.protocol.dkg import make_complaint

from tests.unit.test_audit_support import (
    PAIRWISE,
    RANKED,
    RANKINGS,
    StoredWorld,
    audit,
    forge_state,
    fresh,
    genesis_obj,
    played,
    proven_value,
    reseal,
    resign,
    transactions,
    tx_at,
)

BOTH = pytest.mark.parametrize("mode", [RANKED, PAIRWISE])


def failed(report, *names, area=None):
    """The audit failed, on its own evidence, in every check of ``names`` (and in ``area``)."""
    assert report.verdict == VERDICT_FAILED and not report.ok, report.summary()
    for name in names:
        assert name in report.failed_names(), report.summary()
        check = report.check(name)
        assert check is not None and check.detail  # a reason is given
    wanted = area or names[0].split(".")[0]
    assert wanted in report.failed_areas(), report.summary()
    return report


def chain_holds(report):
    """The chain checks all passed: the lie was caught by something else."""
    assert "chain" not in report.failed_areas(), report.summary()


# -- the honest path ---------------------------------------------------------------------


@BOTH
def test_an_honest_election_exports_and_verifies(mode):
    world, obj = played(mode)
    transcript = ChainTranscript.from_obj(obj)
    assert ChainTranscript.decode(transcript.encode()) == transcript
    report = audit_chain(transcript, genesis_obj(world))
    assert report.verdict == VERDICT_VERIFIED, report.summary()
    assert report.ok and report.failures() == ()
    assert all(check.passed and not check.skipped for check in report.checks)
    assert report.outcome == "tallied" and report.failure_reason is None
    assert report.height == report.finished_height == len(world.blocks)
    # Every published number is the one the audit recomputed, and the chain's.
    published = world.state.get(schema.k_result(world.eid))
    assert report.published == published == report.recomputed
    assert report.recomputed["ballots"] == len(RANKINGS) and report.recomputed["winner"] == 1
    names = [check.name for check in report.checks]
    for area in ("chain", "ceremony", "roll", "ring", "ballots", "decryption", "result", "outcome"):
        assert any(name.startswith(area + ".") for name in names), area
    # The genesis document may also be given as its canonical bytes.
    assert audit_chain(transcript, world.genesis.encode()).ok


def test_export_from_a_block_store_on_disk_gives_the_same_transcript(tmp_path):
    world, obj = played(RANKED)
    directory = world.write_store(tmp_path / "blocks")
    transcript = export_election_from_store(directory, world.genesis, world.eid)
    assert transcript.to_obj() == obj
    assert audit_chain(transcript, genesis_obj(world)).ok


def test_the_transcript_ends_at_the_block_that_finished_the_election():
    world = StoredWorld(mode=RANKED, label="audit-later")
    world.setup().open().vote(RANKINGS).close().decrypt().advance(3)
    transcript = export_election(world.pairs(), world.genesis, world.eid)
    assert len(transcript.blocks) == len(world.blocks) - 3
    assert audit_chain(transcript, genesis_obj(world)).ok


# -- 1. the chain ------------------------------------------------------------------------


def test_a_replaced_commit_signature_fails_the_chain():
    world, obj = fresh(RANKED)
    signature = obj["blocks"][4]["commit"]["signatures"][0]
    signature["signature"] = obj["blocks"][5]["commit"]["signatures"][0]["signature"]
    failed(audit(obj, world), "chain.commits")


def test_a_commit_by_a_key_that_is_no_validator_fails_the_chain():
    world, obj = fresh(RANKED)
    impostor = StoredWorld(mode=RANKED, label="audit-impostor")
    impostor.validator = world.stranger
    impostor.genesis, impostor.chain = world.genesis, world.chain
    reseal(obj, impostor)  # every commit is now signed, correctly, by a stranger
    failed(audit(obj, world), "chain.commits")


def test_a_shortened_chain_fails_the_chain():
    world, obj = fresh(RANKED)
    obj["blocks"].pop()  # the block that tallied: the proofs are of a state the chain never signed
    report = failed(audit(obj, world), "chain.state")
    assert "last block" in report.check("chain.state").detail


def test_a_missing_block_in_the_middle_fails_the_chain():
    world, obj = fresh(RANKED)
    del obj["blocks"][6]
    failed(audit(obj, world), "chain.links")


def test_a_dropped_transaction_without_a_new_seal_fails_the_transaction_root():
    world, obj = fresh(RANKED)
    block, position = transactions(obj, "ballot_cast")[0]
    del obj["blocks"][block]["block"]["txs"][position]
    report = failed(audit(obj, world), "chain.tx_roots")
    assert f"block {block + 1}" in report.check("chain.tx_roots").detail


def test_a_changed_transaction_that_is_not_signed_again_fails_the_chain():
    world, obj = fresh(RANKED)
    where = transactions(obj, "roll_seal")[0]
    tx_at(obj, where)["payload"]["count"] += 1
    failed(audit(reseal(obj, world), world), "chain.tx_signatures")


def test_another_genesis_document_fails_the_chain():
    world, obj = fresh(RANKED)
    other = StoredWorld(mode=RANKED, label="audit-other", chain="another-chain")
    report = audit_chain(ChainTranscript.from_obj(obj), genesis_obj(other))
    failed(report, "chain.links")


# -- 2. the ceremony ---------------------------------------------------------------------


def test_a_changed_salt_fails_the_ceremony():
    world, obj = fresh(RANKED)
    where = transactions(obj, "dkg_commit")[0]
    tx_at(obj, where)["payload"]["salt"] = "11" * 32
    resign(obj, where, world.trustee_keys[0])
    report = failed(audit(reseal(obj, world), world), "ceremony.precommit")
    chain_holds(report)
    assert "trustee 1" in report.check("ceremony.precommit").detail


def test_a_commitment_published_before_every_hash_fails_the_ceremony():
    world, obj = fresh(RANKED)
    last_hash = transactions(obj, "dkg_precommit")[-1]
    first_commit = transactions(obj, "dkg_commit")[0]
    hash_tx, commit_tx = tx_at(obj, last_hash), tx_at(obj, first_commit)
    obj["blocks"][last_hash[0]]["block"]["txs"][last_hash[1]] = commit_tx
    obj["blocks"][first_commit[0]]["block"]["txs"][first_commit[1]] = hash_tx
    report = failed(audit(reseal(obj, world), world), "ceremony.order")
    chain_holds(report)


def test_a_proof_of_a_share_that_is_another_trustees_fails_the_ceremony():
    world, obj = fresh(RANKED)
    first, second = transactions(obj, "dkg_ready")[:2]
    tx_at(obj, second)["payload"]["proof"]["point"] = tx_at(obj, first)["payload"]["proof"]["point"]
    resign(obj, second, world.trustee_keys[1])
    report = failed(audit(reseal(obj, world), world), "ceremony.ready")
    chain_holds(report)


def test_a_changed_commitment_fails_the_ceremony():
    world, obj = fresh(RANKED)
    first, second = transactions(obj, "dkg_commit")[:2]
    coefficients = tx_at(obj, first)["payload"]["commitment"]["coefficients"]
    coefficients[0] = tx_at(obj, second)["payload"]["commitment"]["coefficients"][0]
    resign(obj, first, world.trustee_keys[0])
    report = failed(audit(reseal(obj, world), world), "ceremony.commitments", "ceremony.precommit")
    chain_holds(report)


# -- 3. the roll -------------------------------------------------------------------------


def test_a_changed_seal_digest_fails_the_roll():
    world, obj = fresh(RANKED)
    where = transactions(obj, "roll_seal")[0]
    tx_at(obj, where)["payload"]["digest"] = "22" * 32
    resign(obj, where, world.registrar)
    report = failed(audit(reseal(obj, world), world), "roll.digest")
    chain_holds(report)


def test_a_changed_seal_count_fails_the_roll():
    world, obj = fresh(RANKED)
    where = transactions(obj, "roll_seal")[0]
    tx_at(obj, where)["payload"]["count"] += 1
    resign(obj, where, world.registrar)
    chain_holds(failed(audit(reseal(obj, world), world), "roll.count"))


def test_a_roll_key_without_its_proof_of_possession_fails_the_roll():
    world, obj = fresh(RANKED)
    where = transactions(obj, "roll_add")[0]
    entries = tx_at(obj, where)["payload"]["entries"]
    entries[0]["proof"], entries[1]["proof"] = entries[1]["proof"], entries[0]["proof"]
    resign(obj, where, world.registrar)
    chain_holds(failed(audit(reseal(obj, world), world), "roll.entries"))


def test_a_key_twice_on_the_roll_fails_the_roll():
    world, obj = fresh(RANKED)
    where = transactions(obj, "roll_add")[0]
    entries = tx_at(obj, where)["payload"]["entries"]
    entries.append(dict(entries[0]))
    resign(obj, where, world.registrar)
    chain_holds(failed(audit(reseal(obj, world), world), "roll.distinct"))


def test_a_roll_not_signed_by_the_registrar_fails_the_record():
    world, obj = fresh(RANKED)
    where = transactions(obj, "roll_add")[0]
    resign(obj, where, world.stranger)
    chain_holds(failed(audit(reseal(obj, world), world), "record.signers"))


# -- 4. the ring seed --------------------------------------------------------------------


@BOTH
def test_a_changed_part_of_the_ring_seed_fails_the_ring(mode):
    world, obj = fresh(mode)
    first, second = transactions(obj, "ring_seed_share")
    tx_at(obj, first)["payload"]["partial"]["point"] = tx_at(obj, second)["payload"]["partial"]["point"]
    resign(obj, first, world.trustee_keys[0])
    report = failed(audit(reseal(obj, world), world), "ring.seed")
    chain_holds(report)
    # Without the seed there are no rings: no ballot is accepted on the changed seed's word.
    assert report.check("roll.rings").skipped and report.check("ballots.valid").skipped


def test_a_part_of_the_ring_seed_before_the_seal_fails_the_ring():
    world, obj = fresh(RANKED)
    seal = transactions(obj, "roll_seal")[0][0]
    seed = transactions(obj, "ring_seed_share")[0][0]
    blocks = obj["blocks"]
    blocks[seal]["block"]["txs"], blocks[seed]["block"]["txs"] = (
        blocks[seed]["block"]["txs"],
        blocks[seal]["block"]["txs"],
    )
    chain_holds(failed(audit(reseal(obj, world), world), "ring.order"))


def test_a_part_of_the_ring_seed_sent_for_another_trustee_fails():
    world, obj = fresh(RANKED)
    where = transactions(obj, "ring_seed_share")[0]
    resign(obj, where, world.trustee_keys[2])
    chain_holds(failed(audit(reseal(obj, world), world), "record.signers"))


# -- 5. the ballots ----------------------------------------------------------------------


@BOTH
def test_a_dropped_ballot_fails_the_ballots(mode):
    world, obj = fresh(mode)
    block, position = transactions(obj, "ballot_cast")[2]
    del obj["blocks"][block]["block"]["txs"][position]
    report = failed(audit(reseal(obj, world), world), "ballots.digest")
    chain_holds(report)
    assert "dropped" in report.check("ballots.digest").detail
    assert "outcome.status" in report.failed_names()  # the chain's own count is 5


@BOTH
def test_two_ballots_in_another_order_fail_the_ballots(mode):
    world, obj = fresh(mode)
    first, second = transactions(obj, "ballot_cast")[:2]
    txs_ = obj["blocks"][first[0]]["block"]["txs"]
    txs_[first[1]], txs_[second[1]] = txs_[second[1]], txs_[first[1]]
    report = failed(audit(reseal(obj, world), world), "ballots.digest")
    chain_holds(report)


@BOTH
def test_a_key_image_used_twice_fails_the_ballots(mode):
    world, obj = fresh(mode)
    block, position = transactions(obj, "ballot_cast")[0]
    txs_ = obj["blocks"][block]["block"]["txs"]
    txs_.append(txs_[position])
    report = failed(audit(reseal(obj, world), world), "ballots.unique")
    chain_holds(report)


def test_a_ballot_outside_the_voting_window_fails_the_ballots():
    world, obj = fresh(RANKED)
    block, position = transactions(obj, "ballot_cast")[-1]
    ballot = obj["blocks"][block]["block"]["txs"].pop(position)
    obj["blocks"][block + 1]["block"]["txs"].append(ballot)  # the block that closes the election
    report = failed(audit(reseal(obj, world), world), "ballots.window")
    chain_holds(report)
    assert "outside the voting window" in report.check("ballots.window").detail


@BOTH
def test_a_changed_ballot_fails_the_ballots(mode):
    world, obj = fresh(mode)
    first, second = transactions(obj, "ballot_cast")[:2]
    one, two = tx_at(obj, first)["payload"]["ballot"], tx_at(obj, second)["payload"]["ballot"]
    one["signature"]["c0"] = two["signature"]["c0"]
    report = failed(audit(reseal(obj, world), world), "ballots.valid")
    chain_holds(report)


def test_a_ballot_with_another_voters_ciphertext_fails_the_ballots():
    world, obj = fresh(RANKED)
    first, second = transactions(obj, "ballot_cast")[:2]
    one, two = tx_at(obj, first)["payload"]["ballot"], tx_at(obj, second)["payload"]["ballot"]
    one["box"] = two["box"]  # a copied vote under the first voter's signature
    chain_holds(failed(audit(reseal(obj, world), world), "ballots.valid"))


# -- 6. the decryption -------------------------------------------------------------------


@BOTH
def test_a_changed_decryption_share_fails_the_decryption(mode):
    world, obj = fresh(mode)
    where = transactions(obj, "decrypt_share")[0]
    points = tx_at(obj, where)["payload"]["batch"]["points"]
    points[1], points[2] = points[2], points[1]
    resign(obj, where, world.trustee_keys[0])
    report = failed(audit(reseal(obj, world), world), "decryption.batches")
    chain_holds(report)
    assert "trustee 1" in report.check("decryption.batches").detail


def test_decryption_shares_of_one_trustee_only_fail_the_decryption():
    world, obj = fresh(RANKED)
    block, position = transactions(obj, "decrypt_share")[1]
    del obj["blocks"][block]["block"]["txs"][position]
    report = failed(audit(reseal(obj, world), world), "decryption.threshold")
    chain_holds(report)
    assert "outcome.status" in report.failed_names()  # the blocks do not reach a tally


def test_a_share_sent_under_another_trustees_name_fails():
    world, obj = fresh(RANKED)
    where = transactions(obj, "decrypt_share")[1]
    resign(obj, where, world.trustee_keys[2])
    chain_holds(failed(audit(reseal(obj, world), world), "record.signers"))


# -- 7. the result -----------------------------------------------------------------------


def forged_result(mode, change):
    """The audit of a chain whose validators signed a state with a changed result."""
    world, obj = fresh(mode)
    meta, result = proven_value(obj["meta_proof"]), proven_value(obj["result_proof"])
    change(result)
    report = audit(forge_state(obj, world, meta, result), world)
    chain_holds(report)
    return report


def test_a_forged_state_with_the_true_values_still_verifies():
    # The control of the tests below: forging the state alone changes nothing.
    report = forged_result(RANKED, lambda result: None)
    assert report.verdict == VERDICT_VERIFIED, report.summary()


@BOTH
def test_an_altered_published_count_fails_the_result(mode):
    def change(result):
        result["ballots"] -= 1
        result["counted"] -= 1

    report = failed(forged_result(mode, change), "result.counts", "result.published")
    assert "ballots" in report.check("result.published").detail


@BOTH
def test_a_changed_rule_fails_the_result(mode):
    report = failed(
        forged_result(mode, lambda result: result.update(rule="borda")), "result.rule", "result.published"
    )
    assert "rule" in report.check("result.published").detail


@BOTH
def test_a_changed_winner_fails_the_result(mode):
    failed(forged_result(mode, lambda result: result.update(winner=0)), "result.winner", "result.published")


def test_a_changed_tie_break_seed_fails_the_result():
    failed(
        forged_result(RANKED, lambda result: result.update(tie_seed="33" * 32)),
        "result.tie_seed",
        "result.published",
    )


def test_a_changed_matrix_entry_fails_the_result():
    def change(result):
        result["pairwise"][0][1] += 1

    failed(forged_result(PAIRWISE, change), "result.pairwise", "result.published")


@BOTH
def test_a_number_only_the_full_tally_holds_is_compared_too(mode):
    def change(result):
        result["tally"]["pairwise"][1][0] += 1  # not the winner, not the top-level matrix

    report = forged_result(mode, change)
    assert report.failed_names() == ("result.published",), report.summary()
    assert "tally" in report.check("result.published").detail


def test_a_changed_published_result_without_a_forged_state_fails_the_chain():
    world, obj = fresh(RANKED)
    value = bytes.fromhex(obj["result_proof"]["value"]).replace(b'"winner":1', b'"winner":0')
    obj["result_proof"]["value"] = value.hex()
    failed(audit(obj, world), "chain.state")


def test_a_record_that_says_the_election_failed_fails_the_outcome():
    world, obj = fresh(RANKED)
    meta, result = proven_value(obj["meta_proof"]), proven_value(obj["result_proof"])
    meta["status"], meta["failure"] = "failed", {"reason": "tally_failed", "detail": "x"}
    report = failed(audit(forge_state(obj, world, meta, result), world), "outcome.status")
    chain_holds(report)


def test_a_changed_definition_is_another_election():
    world, obj = fresh(RANKED)
    where = transactions(obj, "election_create")[0]
    tx_at(obj, where)["payload"]["config"]["tally_rule"] = "borda"
    resign(obj, where, world.admin)
    # The definition no longer hashes to the election id: the blocks do not hold this election.
    failed(audit(reseal(obj, world), world), "record.create")


# -- elections that did not reach a result ------------------------------------------------


def audited(world, deadlines=None):
    transcript = export_election(world.pairs(), world.genesis, world.eid)
    assert ChainTranscript.decode(transcript.encode()) == transcript
    return audit_chain(transcript, genesis_obj(world), deadlines=deadlines), transcript


def correctly_failed(report, reason):
    assert report.verdict == VERDICT_VERIFIED, report.summary()
    assert (report.outcome, report.failure_reason) == ("failed", reason)
    check = report.check("outcome.status")
    assert check.passed and f"failed for reason {reason}" in check.detail and "correctly" in check.detail
    assert report.published is None and report.recomputed is None


def test_an_election_that_was_not_ready_audits_as_failed_correctly():
    world = StoredWorld(label="audit-not-ready")
    world.create().open()
    assert world.meta()["failure"]["reason"] == "not_ready"
    report, _ = audited(world)
    correctly_failed(report, "not_ready")


def test_an_election_aborted_by_a_complaint_audits_as_failed_correctly():
    world = StoredWorld(label="audit-complaint")
    world.create()
    world.make_sessions()
    world.precommit()
    world.block([world.tx_commit(i) for i in (1, 2, 3)])
    world.block([world.tx_shares(i) for i in (1, 2, 3)])
    complaint = make_complaint(world.eid, 2, 1, world.transport_secrets[1], world.sessions[0].shares().boxes[0])
    world.block([txs.dkg_complaint(world.chain, world.eid, complaint, world.trustee_keys[1])])
    assert world.meta()["failure"]["reason"] == "dkg_complaint"
    report, _ = audited(world)
    correctly_failed(report, "dkg_complaint")


SHORT = {"ceremony": 6, "decryption": 2, "ring_seed": 2}


@pytest.fixture
def short_deadlines(monkeypatch):
    """A chain whose deadlines are a few blocks; its auditor must be told (``deadlines=SHORT``)."""
    monkeypatch.setattr(schema, "CEREMONY_DEADLINE_BLOCKS", SHORT["ceremony"])
    monkeypatch.setattr(schema, "RING_SEED_DEADLINE_BLOCKS", SHORT["ring_seed"])
    monkeypatch.setattr(schema, "DECRYPTION_DEADLINE_BLOCKS", SHORT["decryption"])


def test_a_missed_ceremony_deadline_audits_as_failed_correctly(short_deadlines):
    world = StoredWorld(label="audit-ceremony-deadline")
    world.create().precommit().advance(5)
    assert world.meta()["failure"]["reason"] == "ceremony_deadline"
    report, _ = audited(world, SHORT)
    correctly_failed(report, "ceremony_deadline")
    assert report.finished_height == world.meta()["finished_height"]


def test_a_missed_ring_seed_deadline_audits_as_failed_correctly(short_deadlines):
    world = StoredWorld(label="audit-seed-deadline")
    world.create().run_dkg().run_roll(seed=False).advance(2)
    assert world.meta()["failure"]["reason"] == "ring_seed_deadline"
    report, _ = audited(world, SHORT)
    correctly_failed(report, "ring_seed_deadline")


def test_a_missed_decryption_deadline_audits_as_failed_correctly(short_deadlines):
    world = StoredWorld(label="audit-decryption-deadline")
    world.setup().open().vote(RANKINGS).close().decrypt(trustees=(1,)).advance(2)
    assert world.meta()["failure"]["reason"] == "decryption_deadline"
    report, _ = audited(world, SHORT)
    correctly_failed(report, "decryption_deadline")


def test_the_deadlines_are_the_auditors_not_the_ones_the_chain_record_claims(short_deadlines):
    # The chain ran under short deadlines and failed the election for missing one.  An auditor
    # who expects the protocol's deadlines is told that the record disagrees, not "failed correctly".
    world = StoredWorld(label="audit-ceremony-deadline")
    world.create().precommit().advance(5)
    report, _ = audited(world)
    check = failed(report, "outcome.status").check("outcome.status")
    assert "deadlines" in check.detail and "'ceremony': 6" in check.detail
    assert report.outcome == "setup"  # under the protocol's deadlines the election is still running


def test_validators_cannot_fail_an_election_by_recording_shorter_deadlines():
    # An honest, unfinished election; validators who sign anything record that it missed a
    # deadline of one block.  The audit runs the timeline under its own deadlines.
    world = StoredWorld(label="audit-forged-deadline")
    world.create().precommit().advance(1)
    transcript = world.export()
    obj = transcript.to_obj()
    meta = proven_value(obj["meta_proof"])
    assert meta["status"] == "setup" and meta["deadlines"] == chain_audit.DEFAULT_DEADLINES
    meta["deadlines"] = {**meta["deadlines"], "ceremony": 1}
    meta["status"], meta["failure"], meta["finished_height"] = "failed", {"reason": "ceremony_deadline"}, 2
    report = failed(audit(forge_state(obj, world, meta), world), "outcome.status")
    detail = report.check("outcome.status").detail
    assert "deadlines" in detail and "'failed'" in detail and report.outcome == "setup"
    # The auditor's own expectation is what counts.  Told to expect one block, it agrees that the election
    # failed, but (round 6) every field of the record is compared, and the forged failure record above is
    # not the one a chain writes (it lacks the deadline's height and the four counts) ...
    short = {**chain_audit.DEFAULT_DEADLINES, "ceremony": 1}
    told = audit_chain(ChainTranscript.from_obj(obj), genesis_obj(world), deadlines=short)
    assert told.failure_reason == "ceremony_deadline" and told.failed_names() == ("outcome.status",)
    assert "failure:" in told.check("outcome.status").detail
    # ... and with the record a chain under that deadline would have written, it verifies.
    meta["failure"] = {
        "deadline_height": 2, "dkg_commits": 0, "dkg_hashes": 3, "dkg_ready": 0, "dkg_shares": 0,
        "reason": "ceremony_deadline",
    }  # fmt: skip
    told = audit_chain(ChainTranscript.from_obj(forge_state(obj, world, meta)), genesis_obj(world), deadlines=short)
    assert told.verdict == VERDICT_VERIFIED and told.failure_reason == "ceremony_deadline", told.summary()


@pytest.mark.parametrize("bad", [{}, {"ceremony": 1}, {"ceremony": 0, "decryption": 1, "ring_seed": 1}, {"ceremony": True, "decryption": 1, "ring_seed": 1}, "short", 5])
def test_deadlines_that_are_not_three_block_counts_fail_the_audit(bad):
    world, obj = played(RANKED)
    report = audit_chain(ChainTranscript.from_obj(obj), genesis_obj(world), deadlines=bad)
    assert report.verdict == VERDICT_FAILED and report.failed_names() == ("outcome.deadlines",)


def test_a_failure_recorded_for_another_reason_fails_the_outcome():
    world = StoredWorld(label="audit-wrong-reason")
    world.create().open()
    report, transcript = audited(world)
    correctly_failed(report, "not_ready")
    obj = transcript.to_obj()
    meta = proven_value(obj["meta_proof"])
    meta["failure"] = {"reason": "dkg_complaint", "verdict": "dealer", "dealer": 1, "complainer": 2}
    lied = failed(audit(forge_state(obj, world, meta), world), "outcome.status")
    assert "not_ready" in lied.check("outcome.status").detail


def test_an_election_nobody_voted_in_verifies_with_the_empty_result():
    world = StoredWorld(label="audit-empty")
    world.setup().open().close()
    report, _ = audited(world)
    assert report.verdict == VERDICT_VERIFIED, report.summary()
    assert report.outcome == "tallied" and report.recomputed["note"] == "no ballots were cast"
    assert report.recomputed == report.published


def test_an_election_that_is_still_open_is_incomplete_not_verified():
    world = StoredWorld(label="audit-open")
    world.setup().open().vote(RANKINGS)
    report, transcript = audited(world)
    assert transcript.result_proof is None
    assert report.verdict == VERDICT_INCOMPLETE and not report.ok, report.summary()
    assert report.outcome == "setup" and report.failures() == ()
    assert report.check("ballots.valid").passed


# -- the phase rules, with validators who put anything in a block ----------------------------
#
# An honest chain refuses these transactions, so they never reach a block.  The audit does not
# take that on trust: each rule is checked again, and each test here fails if its rule is removed.


def move(obj, where, to_block, copy_only=False):
    """Move (or copy) the transaction at ``where`` to the end of the block at position ``to_block``."""
    txs_ = obj["blocks"][where[0]]["block"]["txs"]
    tx = txs_[where[1]] if copy_only else txs_.pop(where[1])
    obj["blocks"][to_block]["block"]["txs"].append(tx)
    return obj


def block_of(obj, tx_type, which=0):
    return transactions(obj, tx_type)[which][0]


def phase(obj, world, name, words):
    report = failed(audit(reseal(obj, world), world), name)
    chain_holds(report)
    assert words in report.check(name).detail, report.check(name).detail
    return report


def test_an_election_not_created_by_an_administrator_fails_the_record():
    world, obj = fresh(RANKED)
    resign(obj, transactions(obj, "election_create")[0], world.stranger)
    phase(obj, world, "record.create", "not signed by an administrator")


def test_an_election_created_twice_fails_the_record():
    world, obj = fresh(RANKED)
    move(obj, transactions(obj, "election_create")[0], 1, copy_only=True)
    phase(obj, world, "record.create", "created a second time")


def test_a_message_before_the_election_exists_fails_the_record():
    world, obj = fresh(RANKED)
    create = transactions(obj, "election_create")[0]
    move(obj, create, block_of(obj, "dkg_commit"))  # the hashes now come before the election
    phase(obj, world, "record.create", "before the election was created")


def test_a_payload_with_an_extra_field_fails_the_record():
    world, obj = fresh(RANKED)
    where = transactions(obj, "roll_seal")[0]
    tx_at(obj, where)["payload"]["note"] = "x"
    resign(obj, where, world.registrar)
    phase(obj, world, "record.decode", "malformed payload")


def test_a_signed_ballot_fails_the_record():
    world, obj = fresh(RANKED)
    resign(obj, transactions(obj, "ballot_cast")[0], world.stranger)
    phase(obj, world, "record.signers", "a ballot must not be signed")


def test_a_trustee_message_signed_by_a_stranger_fails_the_record():
    world, obj = fresh(RANKED)
    resign(obj, transactions(obj, "dkg_precommit")[0], world.stranger)
    phase(obj, world, "record.signers", "not signed by a trustee")


def test_a_ceremony_message_after_the_ceremony_fails_the_ceremony():
    world, obj = fresh(RANKED)
    move(obj, transactions(obj, "dkg_precommit")[0], block_of(obj, "roll_add"), copy_only=True)
    phase(obj, world, "ceremony.order", "after the ceremony was complete")


def test_shares_before_the_trustees_commitment_fail_the_ceremony():
    world, obj = fresh(RANKED)
    move(obj, transactions(obj, "dkg_shares")[0], block_of(obj, "dkg_precommit"))
    phase(obj, world, "ceremony.order", "shares before the trustee's own commitment")


def test_a_ready_proof_before_every_shares_message_fails_the_ceremony():
    world, obj = fresh(RANKED)
    move(obj, transactions(obj, "dkg_ready")[0], block_of(obj, "dkg_commit"))
    phase(obj, world, "ceremony.order", "before every commitment and shares message")


def test_a_roll_entry_after_the_seal_fails_the_roll():
    world, obj = fresh(RANKED)
    move(obj, transactions(obj, "roll_add")[0], block_of(obj, "ring_seed_share"))
    phase(obj, world, "roll.order", "after the roll was sealed")


def test_a_part_of_the_ring_seed_after_the_seed_was_made_fails_the_ring():
    world, obj = fresh(RANKED)
    move(obj, transactions(obj, "ring_seed_share")[0], block_of(obj, "ring_seed_share") + 1, copy_only=True)
    phase(obj, world, "ring.order", "after the seed was made")


def test_a_ballot_before_the_rings_exist_fails_the_ballots():
    world, obj = fresh(RANKED)
    move(obj, transactions(obj, "ballot_cast")[0], block_of(obj, "roll_seal"))
    phase(obj, world, "ballots.window", "before the rings existed")


def test_a_decryption_share_before_the_election_closed_fails_the_record():
    world, obj = fresh(RANKED)
    move(obj, transactions(obj, "decrypt_share")[0], block_of(obj, "ballot_cast"))
    phase(obj, world, "record.order", "before the election was closed")


def test_a_message_after_the_election_failed_fails_the_record():
    world = StoredWorld(label="audit-after-failure")
    world.create().open()
    world.advance(1)
    obj = export_election(world.pairs(), world.genesis, world.eid).to_obj()
    late = txs.dkg_precommit(world.chain, world.eid, bytes(32), world.trustee_keys[0]).to_obj()
    record = {"block": world.blocks[-1].to_obj(), "commit": world.commits[-1].to_obj()}
    record["block"]["txs"].append(late)
    obj["blocks"].append(record)
    meta = proven_value(obj["meta_proof"])
    report = failed(audit(forge_state(obj, world, meta), world), "record.order")
    assert "after the election was failed" in report.check("record.order").detail
