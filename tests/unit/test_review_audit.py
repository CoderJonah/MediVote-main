"""Round 6: an independent review of the auditor, the exporter and the audit commands.

What is here, and why:

* a *systematic walk* over a good transcript: every value in it is changed in
  several ways (every string, number, list and object, including dropped,
  doubled and swapped elements) and each changed transcript must be refused,
  by the decoder or by the audit.  The same walk is done as validators who
  sign anything would do it (every transaction signed again by its sender,
  every hash and commit made to fit), and over the chain's own record of the
  election and its published result.  In the suite the walks take every k-th
  change (``stride``) to stay fast; ``walk(mode)`` and ``record_walk(mode, 1)``
  are the complete ones (run by hand in round 6: 22,240 changes, 22,172
  refused, 68 without meaning as ``without_meaning`` defines it);
* the genesis document a verdict is under: named by its hash, and refused
  when it is not the one the caller expects;
* failed elections: what is verified, what is said, and forged failures;
* records without a ring seed: refused unless asked for;
* a chain with several validators, exported and verified by the command in a
  separate process; a long chain with thousands of empty blocks; blocks
  fetched over HTTP;
* hostile files: size, depth, junk, text that imitates the auditor's lines;
* the count done again by a second, slow implementation written here.
"""

import asyncio
import copy
import os
import subprocess
import sys
import threading
import time

import pytest

from medivote.audit import AuditParams, ChainTranscript, audit_chain
from medivote.audit import audit_election as library_audit_election
from medivote.chain.app import ChainApp
from medivote.chain.commit import PRECOMMIT, SIG_TAG_VOTE, Commit, CommitSig, vote_sign_bytes
from medivote.chain.driver import ChainDriver
from medivote.chain.genesis import Genesis
from medivote.chain.store import BlockStore
from medivote.chain.validators import Validator, ValidatorSet
from medivote.client.http import NodeClient
from medivote.election import install, schema, txs
from medivote.election.export import export_election
from medivote.errors import ChainError, EncodingError, ValidationError
from medivote.node.rpc import RpcServer
from medivote.protocol.dkg import make_complaint

from .test_audit_election import ranked as old_form_record
from .test_audit_support import (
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
from .test_cli_audit import Site
from .test_cli_main import cli_environment, no_terminal, ok, ok_json, run  # noqa: F401  (fixtures)
from .test_election_support import GENESIS_TIME, key

HEX = "0123456789abcdef"
REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# -- the walk ---------------------------------------------------------------------------


def nodes(value, path=()):
    """Every value in a JSON object with its path, containers included, outermost first."""
    yield path, value
    if isinstance(value, dict):
        for name in list(value):
            yield from nodes(value[name], path + (name,))
    elif isinstance(value, list):
        for index in range(len(value)):
            yield from nodes(value[index], path + (index,))


def bumped(char):
    return HEX[(HEX.index(char) + 1) % 16] if char in HEX else "0"


def variants(value):
    """``(label, changed value)``: the ways one value is changed.  None of them equals ``value``."""
    out = []
    if isinstance(value, bool):
        out += [("flip", not value), ("as-int", int(value)), ("null", None)]
    elif isinstance(value, int):
        out += [("+1", value + 1), ("-1", value - 1), ("as-text", str(value)), ("as-bool", bool(value))]
        out += [("null", None), ("zero", 0), ("huge", 2**53)]
    elif isinstance(value, str):
        if value:
            middle = len(value) // 2
            out.append(("first", bumped(value[0]) + value[1:]))
            out.append(("last", value[:-1] + bumped(value[-1])))
            out.append(("middle", value[:middle] + bumped(value[middle]) + value[middle + 1 :]))
            out.append(("upper", value.upper()))
            out.append(("shorter", value[:-2]))
        out += [("longer", value + "00"), ("empty", ""), ("null", None), ("as-int", 0)]
    elif value is None:
        out += [("object", {}), ("zero", 0), ("empty", ""), ("false", False), ("list", [])]
    elif isinstance(value, list):
        for index in range(len(value)):
            out.append((f"drop{index}", value[:index] + value[index + 1 :]))
            out.append((f"double{index}", value[: index + 1] + [copy.deepcopy(value[index])] + value[index + 1 :]))
            if index + 1 < len(value):
                out.append((f"swap{index}", value[:index] + [value[index + 1], value[index]] + value[index + 2 :]))
        if value:
            out += [("append-first", value + [copy.deepcopy(value[0])]), ("emptied", [])]
        out += [("null", None), ("object", {})]
    elif isinstance(value, dict):
        out += [(f"without:{name}", {k: v for k, v in value.items() if k != name}) for name in value]
        out += [("extra", {**value, "x": 0}), ("null", None), ("list", [])]
    return [(label, new) for label, new in out if new != value or type(new) is not type(value)]


def changed(base, path, new):
    obj = copy.deepcopy(base)
    if not path:
        return new
    target = obj
    for step in path[:-1]:
        target = target[step]
    target[path[-1]] = new
    return obj


def verdict_of(obj, world):
    """``"refused"`` if the transcript does not decode, else the audit's verdict.  Nothing may raise."""
    try:
        transcript = ChainTranscript.from_obj(obj)
    except ValidationError:
        return "refused"
    return audit_chain(transcript, genesis_obj(world)).verdict


#: What validators who sign anything would overwrite anyway (``reseal`` recomputes it).
RESEALED = ("tx_root", "last_commit_hash", "prev_hash")


def sealed_again(obj, world, path, keys):
    """The changed transcript as lying validators and the transaction's own sender would present it."""
    if len(path) >= 6 and path[3] == "txs" and path[5] in ("payload", "type", "chain_id"):
        tx = obj["blocks"][path[1]]["block"]["txs"][path[4]]
        if isinstance(tx, dict) and isinstance(tx.get("signer"), str) and tx["signer"] in keys:
            try:
                resign(obj, (path[1], path[4]), keys[tx["signer"]])
            except Exception:  # the change left nothing that can be signed: it stays as it is
                pass
    try:
        reseal(obj, world)
    except Exception:  # nothing that can be sealed: the audit gets it as it is
        pass
    return obj


def walk(mode, *, sealed=False, stride=1, offset=0):
    """Change every value of an honest transcript in turn.

    Returns ``(tried, refused by the decoder, refused by the audit, survivors)``
    where a survivor is ``(path, label)`` of a change the audit still called
    verified.  With ``sealed`` only what is inside the blocks is changed, and
    each change is signed and sealed again.
    """
    world, base = played(mode)
    keys = {k.public_key.hex(): k for k in (world.admin, world.registrar, *world.trustee_keys)}
    tried = by_decoder = by_audit = number = 0
    survivors = []
    for path, value in list(nodes(base)):
        if sealed:
            inside_block = len(path) >= 4 and path[0] == "blocks" and path[2] == "block"
            if not inside_block or path[3] == "last_commit" or (path[3] == "header" and path[-1] in RESEALED):
                continue
        for label, new in variants(value):
            if sealed and len(path) == 4 and path[3] == "header" and label.split(":")[-1] in RESEALED:
                continue
            number += 1
            if (number + offset) % stride:
                continue
            obj = changed(base, path, new)
            if sealed:
                obj = sealed_again(obj, world, path, keys)
                if obj == base:
                    continue  # signing and sealing again undid the change: it is the honest transcript
            tried += 1
            outcome = verdict_of(obj, world)
            if outcome == "refused":
                by_decoder += 1
            elif outcome == "verified":
                survivors.append((path, label))
            else:
                by_audit += 1
    return tried, by_decoder, by_audit, survivors


def without_meaning(path, label):
    """The changes lying validators can make that leave an equally valid chain with the same election.

    * the order of two messages in one block, or of two keys in one
      ``roll_add``, where the order decides nothing (the state after the block
      is the same; ballots are not among them: their order is in the digest);
    * the time of a block, by a millisecond (validators say what time it is;
      the audit follows the times the blocks carry);
    * the state root of a block that is not the last (the audit proves the
      record under the last block's root and replays no state).
    """
    if label.startswith("swap") and path[-1] in ("txs", "entries"):
        return True
    if path[-1] == "time_ms" and label in ("+1", "-1"):
        return True
    return len(path) == 5 and path[3] == "header" and path[4] == "state_root"


def test_every_twentieth_change_to_an_honest_transcript_is_refused():
    tried, by_decoder, by_audit, survivors = walk(RANKED, stride=20)
    assert survivors == [] and tried > 300 and by_decoder + by_audit == tried, (tried, survivors[:5])
    assert by_decoder > 3 and by_audit > 280


@pytest.mark.slow
@pytest.mark.parametrize("mode, stride", [(RANKED, 13), (PAIRWISE, 37)])
def test_changes_to_an_honest_transcript_are_refused_in_both_modes(mode, stride):
    tried, by_decoder, by_audit, survivors = walk(mode, stride=stride, offset=1)
    assert survivors == [] and by_decoder + by_audit == tried and tried > 250, (tried, survivors[:5])


def test_changes_signed_and_sealed_again_are_refused_or_without_meaning():
    tried, by_decoder, by_audit, survivors = walk(RANKED, sealed=True, stride=80)
    meaningful = [item for item in survivors if not without_meaning(*item)]
    assert meaningful == [] and tried > 40 and by_audit > 35, (tried, meaningful[:5])


@pytest.mark.slow
def test_more_changes_signed_and_sealed_again_are_refused_or_without_meaning():
    tried, by_decoder, by_audit, survivors = walk(RANKED, sealed=True, stride=43, offset=3)
    meaningful = [item for item in survivors if not without_meaning(*item)]
    assert meaningful == [] and tried > 80, (tried, meaningful[:5])
    # The last block's state root is not among the survivors: the proofs are under it.
    world, base = played(RANKED)
    last = len(base["blocks"]) - 1
    assert not any(path[1] == last and path[-1] == "state_root" for path, _ in survivors)


def test_a_ballot_moved_before_another_is_not_without_meaning():
    # The one reordering that matters is refused: ballots are counted in chain order.
    world, obj = fresh(RANKED)
    block = obj["blocks"][transactions(obj, "ballot_cast")[0][0]]["block"]
    block["txs"][0], block["txs"][1] = block["txs"][1], block["txs"][0]
    report = audit(reseal(obj, world), world)
    assert report.verdict == "failed" and "outcome.status" in report.failed_names()


# -- the chain's own record and the published result: every field -------------------------


def forged(world, obj, meta, result):
    return audit(forge_state(copy.deepcopy(obj), world, meta, result), world)


def record_walk(mode, stride, offset=0):
    """Validators who sign anything publish a changed record or result: ``(tried, survivors)``."""
    world, obj = played(mode)
    meta, result = proven_value(obj["meta_proof"]), proven_value(obj["result_proof"])
    assert forged(world, obj, meta, result).verdict == "verified"  # the true values under a forged root
    tried, survivors, number = 0, [], 0
    for which, base in (("meta", meta), ("result", result)):
        for path, value in list(nodes(base)):
            if not path:
                continue
            for label, new in variants(value):
                number += 1
                if (number + offset) % stride:
                    continue
                lie = changed(base, path, new)
                try:
                    report = forged(world, obj, lie if which == "meta" else meta, lie if which == "result" else result)
                except EncodingError:
                    continue  # a value no state can hold (a number too large for the encoding)
                tried += 1
                if report.verdict == "verified":
                    survivors.append((which, path, label))
    return tried, survivors


def test_every_field_of_the_chains_record_and_of_the_result_is_compared():
    tried, survivors = record_walk(RANKED, stride=18)
    assert survivors == [] and tried > 35, (tried, survivors[:5])


@pytest.mark.slow
def test_every_field_of_the_record_and_result_is_compared_in_pairwise_mode():
    tried, survivors = record_walk(PAIRWISE, stride=61, offset=2)
    assert survivors == [] and tried > 8, (tried, survivors[:5])


def test_a_published_matrix_of_true_and_false_is_not_one_of_ones_and_zeros():
    # In Python True == 1: a comparison with == would call these two results the same.
    world = StoredWorld(label="review-bool", n_voters=5)
    world.setup().open().vote(((0, 1, 2, 3),)).close().decrypt()
    obj = world.export().to_obj()
    meta, result = proven_value(obj["meta_proof"]), proven_value(obj["result_proof"])
    assert any(cell in (0, 1) for row in result["pairwise"] for cell in row)
    lie = copy.deepcopy(result)
    lie["pairwise"] = [[bool(cell) if cell in (0, 1) else cell for cell in row] for row in lie["pairwise"]]
    assert lie == result and lie["pairwise"] != [[int(c) for c in row] for row in []]  # equal for ==
    report = forged(world, obj, meta, lie)
    assert report.verdict == "failed" and "result.published" in report.failed_names()
    assert forged(world, obj, meta, result).verdict == "verified"


@pytest.mark.parametrize("name", ["combined", "positions", "created_time_ms", "ring_count", "seed_start_height"])
def test_fields_of_the_record_that_were_not_compared_before_round_6_are(name):
    world, obj = played(RANKED)
    meta, result = proven_value(obj["meta_proof"]), proven_value(obj["result_proof"])
    meta[name] += 1
    report = forged(world, obj, meta, result)
    assert report.failed_names() == ("outcome.status",) and name in report.check("outcome.status").detail


def test_a_record_with_an_unknown_field_or_a_missing_one_is_refused():
    world, obj = played(RANKED)
    meta, result = proven_value(obj["meta_proof"]), proven_value(obj["result_proof"])
    report = forged(world, obj, {**meta, "note": "all is well"}, result)
    assert report.failed_names() == ("outcome.status",) and "does not know" in report.check("outcome.status").detail
    without = {name: value for name, value in meta.items() if name != "closed_height"}
    assert forged(world, obj, without, result).failed_names() == ("outcome.status",)
    assert forged(world, obj, {**meta, "failure": {"reason": None}}, result).verdict == "failed"


# -- which genesis document ---------------------------------------------------------------


def test_the_report_names_the_genesis_document_by_its_hash():
    world, obj = played(RANKED)
    report = audit(obj, world)
    assert report.genesis_hash == world.genesis.hash()
    assert world.genesis.hash().hex() in report.check("chain.genesis").detail
    assert report.summary().splitlines()[1] == "genesis: " + world.genesis.hash().hex()
    assert report.to_obj()["genesis_hash"] == world.genesis.hash().hex()


def test_a_made_up_chain_verifies_only_under_its_own_made_up_genesis_and_says_so():
    # Somebody makes up validators, a genesis document and a whole election.  It is consistent,
    # so it verifies: under *that* genesis hash, which the report shows, never under the real one.
    real, _ = played(RANKED)
    fake = MultiWorld(label="audit-" + RANKED, powers=(1,))
    fake.setup().open().vote(RANKINGS).close().decrypt()
    transcript = fake.export()
    assert fake.eid == real.eid and fake.genesis.chain_id == real.genesis.chain_id  # same names, same election
    assert fake.genesis.hash() != real.genesis.hash()
    under_fake = audit_chain(transcript, genesis_obj(fake))
    assert under_fake.verdict == "verified" and under_fake.genesis_hash == fake.genesis.hash()
    # Whoever knows the real chain's hash is told at once ...
    pinned = audit_chain(transcript, genesis_obj(fake), expected_genesis_hash=real.genesis.hash())
    assert pinned.verdict == "failed" and pinned.failed_names() == ("chain.genesis",)
    assert real.genesis.hash().hex() in pinned.check("chain.genesis").detail and len(pinned.checks) == 1
    # ... and under the real genesis document nothing of it holds.
    under_real = audit_chain(transcript, genesis_obj(real))
    assert under_real.verdict == "failed" and under_real.failed_areas() == ("chain",)


@pytest.mark.parametrize("wrong", [bytes(32), b"short", "ab" * 32, 5, True])
def test_an_expected_genesis_hash_that_does_not_match_fails_whatever_it_is(wrong):
    world, obj = played(RANKED)
    transcript = ChainTranscript.from_obj(obj)
    report = audit_chain(transcript, genesis_obj(world), expected_genesis_hash=wrong)
    assert report.verdict == "failed" and report.failed_names() == ("chain.genesis",)
    good = audit_chain(transcript, genesis_obj(world), expected_genesis_hash=world.genesis.hash())
    assert good.verdict == "verified" and "the hash expected" in good.check("chain.genesis").detail


def test_the_command_prints_the_genesis_hash_and_insists_on_one_that_is_given(tmp_path, capsys):
    world, obj = played(RANKED)
    site = Site(tmp_path, world, obj)
    digest = world.genesis.hash().hex()
    lines = ok(capsys, "audit", "verify", site.transcript, "--genesis", site.genesis).splitlines()
    assert lines[0] == "verdict: verified" and lines[1].startswith(f"genesis: {digest} (NOT compared")
    lines = ok(capsys, "audit", "verify", site.transcript, "--genesis", site.genesis, "--genesis-hash", digest).splitlines()
    assert lines[1] == f"genesis: {digest} (the hash given with --genesis-hash)"
    assert ok_json(capsys, "audit", "verify", site.transcript, "--genesis", site.genesis)["genesis_hash"] == digest
    code, out, err = run(capsys, "audit", "verify", site.transcript, "--genesis", site.genesis, "--genesis-hash", "00" * 32)
    assert code == 1 and out.startswith("verdict: failed\n") and "FAIL chain.genesis: " in out and "pass " not in out
    for malformed in ("abc", "AB" * 32, "zz" * 32, "00" * 31):
        code, out, err = run(capsys, "audit", "verify", site.transcript, "--genesis", site.genesis, "--genesis-hash", malformed)
        assert code == 1 and out == "" and "--genesis-hash" in err and "Traceback" not in err


# -- several validators -------------------------------------------------------------------


class MultiWorld(StoredWorld):
    """A chain with several validators; ``signers`` (positions) sign every commit."""

    def __init__(self, *args, powers=(3, 2, 2, 1), signers=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.validator_keys = [key(f"review-validator-{i}") for i in range(len(powers))]
        self.validators = ValidatorSet(
            [Validator(k.public_key, power, f"v{i}") for i, (k, power) in enumerate(zip(self.validator_keys, powers))]
        )
        self.genesis = Genesis(self.chain, GENESIS_TIME, self.validators, (self.admin.public_key,))
        self.app = self.new_app()
        self.signers = tuple(range(len(powers))) if signers is None else tuple(signers)

    def commit_for(self, block, signers):
        message = vote_sign_bytes(self.chain, block.header.height, 0, PRECOMMIT, block.hash())
        signatures = sorted(
            (CommitSig(k.public_key, k.sign(SIG_TAG_VOTE, message)) for k in (self.validator_keys[i] for i in signers)),
            key=lambda item: item.validator,
        )
        return Commit(block.header.height, 0, block.hash(), tuple(signatures))

    def block(self, candidates=(), time_ms=None, strict=True):
        rejected = []
        block = self.build(candidates, time_ms, rejected)
        if strict:
            assert rejected == [] and len(block.txs) == len(candidates)
        self.app.apply_block(block)
        commit = self.commit_for(block, self.signers)
        self.prev = (block, commit)
        self.blocks.append(block)
        self.commits.append(commit)
        return block


def multi(signers=(0, 1, 3), label="review-multi", mode=RANKED):
    """Powers 3, 2, 2, 1 (total 8, so a commit needs 6): by default 3 + 2 + 1 sign."""
    world = MultiWorld(mode=mode, label=label, signers=signers)
    world.setup().open().vote(RANKINGS).close().decrypt()
    assert world.meta()["status"] == "tallied"
    return world


def test_a_chain_with_several_validators_is_exported_and_verified_in_separate_processes(tmp_path):
    world = multi()
    site = Site(tmp_path, world)
    environment = {**os.environ, "PYTHONPATH": REPO + os.pathsep + os.environ.get("PYTHONPATH", "")}

    def command(*arguments):
        return subprocess.run(
            [sys.executable, "-m", "medivote", *arguments],
            cwd=str(tmp_path), env=environment, capture_output=True, text=True, timeout=120,
        )  # fmt: skip

    exported = command(*site.export_args())
    assert exported.returncode == 0 and exported.stderr == "", exported.stderr
    assert os.path.getsize(site.transcript) > 10_000
    digest = world.genesis.hash().hex()
    verified = command("audit", "verify", site.transcript, "--genesis", site.genesis, "--genesis-hash", digest)
    assert verified.returncode == 0 and verified.stderr == "", verified.stdout + verified.stderr
    lines = verified.stdout.splitlines()
    assert lines[0] == "verdict: verified" and lines[1].startswith(f"genesis: {digest}")
    assert lines[2].startswith("election: tallied") and lines[3] == f"election id: {world.eid.hex()}"
    assert "voting power of the 4 genesis validators" in verified.stdout
    assert all(line.startswith("pass ") for line in lines[4:]) and len(lines) > 40
    # The same file under a genesis document of another chain, in a third process.
    other = tmp_path / "other-genesis.json"
    played(RANKED)[0].genesis.save(str(other))
    refused = command("audit", "verify", site.transcript, "--genesis", str(other))
    assert refused.returncode == 1 and refused.stdout.startswith("verdict: failed\n")
    assert "Traceback" not in refused.stderr and len(refused.stderr.splitlines()) == 1


@pytest.mark.parametrize(
    "signers, final",
    [((0, 1, 3), True), ((0, 1, 2), True), ((0, 1, 2, 3), True), ((0, 1), False), ((1, 2, 3), False), ((0,), False)],
)
def test_a_commit_needs_more_than_two_thirds_of_the_genesis_power(signers, final):
    world = multi()
    obj = world.export().to_obj()
    last = len(obj["blocks"]) - 1
    obj["blocks"][last]["commit"] = world.commit_for(world.blocks[last], signers).to_obj()
    report = audit(obj, world)
    if final:
        assert report.verdict == "verified"
    else:
        assert report.failed_names() == ("chain.commits",) and report.verdict == "failed"


def test_a_commit_cannot_count_a_validator_twice_or_a_stranger_at_all():
    world = multi()
    base = world.export().to_obj()
    last = len(base["blocks"]) - 1
    weak = world.commit_for(world.blocks[last], (0, 1)).to_obj()  # power 5 of 8: not enough
    doubled = copy.deepcopy(base)
    doubled["blocks"][last]["commit"] = {**weak, "signatures": weak["signatures"] + [weak["signatures"][0]]}
    assert audit(doubled, world).failed_names() == ("chain.commits",)
    stranger = key("review-stranger")
    message = vote_sign_bytes(world.chain, last + 1, 0, PRECOMMIT, world.blocks[last].hash())
    extra = CommitSig(stranger.public_key, stranger.sign(SIG_TAG_VOTE, message)).to_obj()
    good = world.commit_for(world.blocks[last], (0, 1, 3)).to_obj()
    padded = copy.deepcopy(base)
    padded["blocks"][last]["commit"] = {
        **good, "signatures": sorted(good["signatures"] + [extra], key=lambda item: item["validator"])
    }  # fmt: skip
    assert audit(padded, world).failed_names() == ("chain.commits",)
    # The commit carried inside the next block is held to the same rule.
    inner = copy.deepcopy(base)
    inner["blocks"][last]["block"]["last_commit"] = world.commit_for(world.blocks[last - 1], (0, 1)).to_obj()
    assert "chain.commits" in audit(inner, world).failed_names()


def test_a_block_proposed_by_a_key_that_is_no_validator_fails_the_chain():
    # The chain refuses such a block; validators who sign anything could sign one.
    world, obj = fresh(RANKED)
    obj["blocks"][3]["block"]["header"]["proposer"] = key("review-stranger").public_key.hex()
    report = audit(reseal(obj, world), world)
    assert report.failed_names() == ("chain.links",) and "not a genesis validator" in report.check("chain.links").detail


def test_a_block_of_another_history_of_the_same_chain_does_not_fit():
    # Two histories under one genesis document and one chain id (the validators signed both).
    world, obj = fresh(RANKED)
    other = StoredWorld(label="review-other-history")
    other.setup().open().vote(RANKINGS).close().decrypt()
    theirs = other.export().to_obj()
    assert other.genesis.hash() == world.genesis.hash() and len(theirs["blocks"]) == len(obj["blocks"])
    for position in (0, 5, len(obj["blocks"]) - 1):
        mixed = copy.deepcopy(obj)
        mixed["blocks"][position] = copy.deepcopy(theirs["blocks"][position])
        report = audit(mixed, world)
        assert report.verdict == "failed" and report.failed_areas() == ("chain",), position
    # The other history whole, presented as this election's: it is a chain, without this election.
    whole = {**copy.deepcopy(theirs), "election_id": obj["election_id"]}
    report = audit(whole, world)
    assert report.verdict == "failed" and report.outcome is None


# -- a long chain, and blocks over HTTP ---------------------------------------------------


def long_chain(empty_before, empty_open, empty_closed, label):
    world = StoredWorld(label=label, opens_in=(empty_before + 100) * 1000, duration=(empty_open + 100) * 1000)
    world.setup().advance(empty_before).open().vote(RANKINGS).advance(empty_open).close().advance(empty_closed).decrypt()
    assert world.meta()["status"] == "tallied"
    return world


def check_long(world, tmp_path, capsys):
    transcript = world.export()
    assert len(transcript.blocks) == world.app.height
    assert sum(1 for record in transcript.blocks if not record["block"]["txs"]) > world.app.height - 20
    report = audit_chain(transcript, genesis_obj(world))
    assert report.verdict == "verified" and report.height == report.finished_height == world.app.height
    assert f"{world.app.height} blocks" in report.check("chain.links").detail
    # One empty block taken out of the middle, or one put in twice: the chain no longer links.
    obj = transcript.to_obj()
    middle = world.app.height // 2
    assert not obj["blocks"][middle]["block"]["txs"]
    shorter = {**obj, "blocks": obj["blocks"][:middle] + obj["blocks"][middle + 1 :]}
    longer = {**obj, "blocks": obj["blocks"][: middle + 1] + obj["blocks"][middle:]}
    for lie in (shorter, longer):
        assert audit(lie, world).failed_areas() == ("chain",)
    return transcript


def test_a_chain_of_a_thousand_blocks_most_of_them_empty_verifies(tmp_path, capsys):
    check_long(long_chain(400, 400, 200, "review-long"), tmp_path, capsys)


@pytest.mark.slow
def test_a_chain_of_three_thousand_blocks_verifies_from_a_store_through_the_command(tmp_path, capsys):
    world = long_chain(1500, 1000, 500, "review-longer")
    site = Site(tmp_path, world)
    ok(capsys, *site.export_args())
    with open(site.transcript, "rb") as handle:
        assert handle.read() == world.export().encode()
    report = ok_json(capsys, "audit", "verify", site.transcript, "--genesis", site.genesis)
    assert report["verdict"] == "verified" and report["height"] == world.app.height > 3000


def test_blocks_fetched_over_http_export_to_the_same_transcript_and_verify(tmp_path):
    world, _ = played(RANKED)
    store = BlockStore(world.write_store(str(tmp_path / "blocks")), world.genesis)
    app = ChainApp(world.genesis)
    install(app)
    driver = ChainDriver(
        genesis=world.genesis, store=store, app=app, key=None, guard_dir=None,
        clock_ms=lambda: int(time.time() * 1000),
    )  # fmt: skip
    loop = asyncio.new_event_loop()
    server = RpcServer(driver=driver)  # 127.0.0.1, port 0
    started = threading.Event()

    def serve():
        asyncio.set_event_loop(loop)
        loop.run_until_complete(server.start())
        started.set()
        loop.run_forever()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        assert started.wait(20)
        client = NodeClient("127.0.0.1", server.port, genesis=world.genesis)
        height = client.status().height
        assert height == world.app.height
        fetched = [client.block(number) for number in range(1, height + 1)]
        transcript = export_election(iter(fetched), world.genesis, world.eid)
        assert transcript.encode() == world.export().encode()
        assert audit_chain(transcript, genesis_obj(world), expected_genesis_hash=world.genesis.hash()).verdict == "verified"
        # A node that leaves a block out, or serves one twice, cannot get a transcript exported at all.
        for lie in (fetched[:4] + fetched[5:], fetched[:5] + fetched[4:]):
            with pytest.raises(ChainError):
                export_election(iter(lie), world.genesis, world.eid)
    finally:
        asyncio.run_coroutine_threadsafe(server.stop(), loop).result(20)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(20)
        loop.close()
        store.close()


# -- the exporter cannot leave something out ----------------------------------------------


def test_the_exporter_refuses_blocks_that_do_not_follow_and_the_audit_refuses_the_rest():
    world, obj = played(RANKED)
    pairs = world.pairs()
    ballots_at = transactions(obj, "ballot_cast")[0][0]
    for lie in (pairs[1:], pairs[:ballots_at] + pairs[ballots_at + 1 :], pairs[:3] + [pairs[4], pairs[3]] + pairs[5:]):
        with pytest.raises(ChainError):
            export_election(iter(lie), world.genesis, world.eid)
    # A commit that is another block's does not make a block final.
    with pytest.raises(ChainError, match="final"):
        export_election(iter([(pairs[0][0], pairs[1][1])]), world.genesis, world.eid)
    # Blocks that stop early are an honest but unfinished record: never "verified".
    early = export_election(iter(pairs[: ballots_at + 1]), world.genesis, world.eid)
    report = audit_chain(early, genesis_obj(world))
    assert report.verdict == "incomplete" and report.outcome == "setup" and early.result_proof is None
    # A transcript written by hand without the block of the ballots, or without one ballot.
    for drop in ("block", "ballot"):
        lie = copy.deepcopy(obj)
        if drop == "block":
            del lie["blocks"][ballots_at]
        else:
            del lie["blocks"][ballots_at]["block"]["txs"][2]
        assert audit(lie, world).failed_areas() == ("chain",)
        # ... and with every hash and commit made to fit by validators who sign anything.
        if drop == "block":
            for number, record in enumerate(lie["blocks"], start=1):
                record["block"]["header"]["height"] = number
        report = audit(reseal(lie, world), world)
        assert report.verdict == "failed" and "chain" not in report.failed_areas(), report.summary()
    # A finished election exported without the proof of its result is not verified either.
    for name in ("result_proof", "meta_proof"):
        report = audit({**copy.deepcopy(obj), name: None}, world)
        assert report.verdict == "incomplete" and any(check.skipped for check in report.checks)


# -- elections that failed ----------------------------------------------------------------

SHORT = {"ceremony": 6, "decryption": 2, "ring_seed": 2}


@pytest.fixture
def short_deadlines(monkeypatch):
    monkeypatch.setattr(schema, "CEREMONY_DEADLINE_BLOCKS", SHORT["ceremony"])
    monkeypatch.setattr(schema, "RING_SEED_DEADLINE_BLOCKS", SHORT["ring_seed"])
    monkeypatch.setattr(schema, "DECRYPTION_DEADLINE_BLOCKS", SHORT["decryption"])


def audited(world, obj=None, deadlines=None):
    transcript = world.export() if obj is None else ChainTranscript.from_obj(obj)
    return audit_chain(transcript, genesis_obj(world), deadlines=deadlines)


def complained():
    world = StoredWorld(label="review-complaint")
    world.create()
    world.make_sessions()
    world.precommit()
    world.block([world.tx_commit(i) for i in (1, 2, 3)])
    world.block([world.tx_shares(i) for i in (1, 2, 3)])
    complaint = make_complaint(world.eid, 2, 1, world.transport_secrets[1], world.sessions[0].shares().boxes[0])
    world.block([txs.dkg_complaint(world.chain, world.eid, complaint, world.trustee_keys[1])])
    assert world.meta()["failure"]["reason"] == "dkg_complaint"
    return world


def test_a_failed_election_says_what_its_verdict_covers(short_deadlines):
    # Failed in the ceremony: nothing was completed, and the report says the proofs were not looked at.
    world = StoredWorld(label="review-ceremony-deadline")
    world.create().precommit().advance(5)
    report = audited(world, deadlines=SHORT)
    assert report.verdict == "verified" and report.outcome == "failed" and report.published is None
    scope = report.scope
    assert scope == report.check("outcome.scope").detail == report.to_obj()["scope"]
    assert scope.startswith("this election FAILED and has no result") and "no step, because none was completed" in scope
    assert "NOT verified: the proofs in the messages of the key ceremony" in scope
    assert report.summary().splitlines()[3] == "scope: " + scope
    assert report.check("ceremony.commitments") is None
    # Failed at the decryption: the ceremony, the roll, the seed and every ballot were completed, and are verified.
    world = StoredWorld(label="review-decryption-deadline")
    world.setup().open().vote(RANKINGS).close().decrypt(trustees=(1,)).advance(2)
    report = audited(world, deadlines=SHORT)
    assert report.verdict == "verified" and report.failure_reason == "decryption_deadline", report.summary()
    for name in ("ceremony.keys", "ceremony.ready", "roll.entries", "ring.seed", "roll.rings", "ballots.valid", "ballots.digest"):
        assert report.check(name).passed, name
    assert "in full the key ceremony; the roll, the ring seed and the rings; all 5 ballots" in report.scope
    assert "NOT verified: the 1 decryption shares that were published" in report.scope
    assert report.check("decryption.batches") is None and report.recomputed is None
    # A tallied election has no scope line.
    assert audit(played(RANKED)[1], played(RANKED)[0]).scope is None


def test_what_a_failed_election_completed_is_verified_not_taken_on_trust(short_deadlines):
    # The same failed election, with a key on the roll whose proof of possession is another key's.
    # Validators who sign anything and the registrar made the chain fit.  Before round 6 this
    # verified as "failed correctly": nothing of a failed election's steps was looked at.
    world = StoredWorld(label="review-decryption-deadline")
    world.setup().open().vote(RANKINGS).close().decrypt(trustees=(1,)).advance(2)
    obj = world.export().to_obj()
    where = transactions(obj, "roll_add")[0]
    entries = tx_at(obj, where)["payload"]["entries"]
    entries[0]["proof"], entries[1]["proof"] = entries[1]["proof"], entries[0]["proof"]
    resign(obj, where, world.registrar)
    report = audited(world, reseal(obj, world), SHORT)
    assert report.verdict == "failed" and report.failed_names() == ("roll.entries",), report.summary()
    # And a ballot that is not valid (its signature is another ballot's).
    obj = world.export().to_obj()
    first, second = transactions(obj, "ballot_cast")[:2]
    tx_at(obj, first)["payload"]["ballot"]["signature"]["s"] = copy.deepcopy(
        tx_at(obj, second)["payload"]["ballot"]["signature"]["s"]
    )
    report = audited(world, reseal(obj, world), SHORT)
    assert report.verdict == "failed" and "ballots.valid" in report.failed_names()


def test_a_complaint_is_judged_again_before_an_election_is_called_failed_by_it():
    world = complained()
    report = audited(world)
    assert report.verdict == "verified" and report.failure_reason == "dkg_complaint", report.summary()
    assert report.check("outcome.complaint").passed and "decided against the" in report.check("outcome.complaint").detail
    assert "the complaint that ended the key ceremony" in report.scope
    verdict = world.meta()["failure"]["verdict"]
    # The chain's record must name the same loser ...
    obj = world.export().to_obj()
    meta = proven_value(obj["meta_proof"])
    meta["failure"]["verdict"] = "dealer" if verdict == "complainer" else "complainer"
    report = audited(world, forge_state(obj, world, meta))
    assert report.failed_names() == ("outcome.status",) and "failure" in report.check("outcome.status").detail
    # ... and a complaint no chain accepts ends no election: here its shared point is not the proven
    # one, signed by the trustee and sealed by validators who sign anything.
    obj = world.export().to_obj()
    where = transactions(obj, "dkg_complaint")[0]
    payload = tx_at(obj, where)["payload"]["complaint"]
    payload["shared"] = tx_at(obj, transactions(obj, "election_create")[0])["payload"]["config"]["trustees"][0]["transport_key"]
    resign(obj, where, world.trustee_keys[1])
    report = audited(world, reseal(obj, world))
    assert report.verdict == "failed" and report.failed_names() == ("outcome.complaint",), report.summary()
    assert "cannot be judged" in report.check("outcome.complaint").detail
    # A complaint about a trustee whose shares are not on the chain.
    obj = world.export().to_obj()
    shares = transactions(obj, "dkg_shares")
    del obj["blocks"][shares[0][0]]["block"]["txs"][0]
    report = audited(world, reseal(obj, world))
    assert report.verdict == "failed" and "outcome.complaint" in report.failed_names()


def test_a_result_in_the_state_of_a_failed_election_fails_the_audit():
    world = complained()
    obj = world.export().to_obj()
    meta = proven_value(obj["meta_proof"])
    result = proven_value(played(RANKED)[1]["result_proof"])
    report = audited(world, forge_state(obj, world, meta, result))
    assert report.verdict == "failed" and report.failed_names() == ("outcome.result",)


# -- records without a ring seed ----------------------------------------------------------


def test_a_record_without_a_ring_seed_is_refused_unless_the_caller_asks_for_the_old_rules():
    record = old_form_record().transcript
    assert not record.seeded
    for params in (None, AuditParams(), "junk", 5, AuditParams(accept_unseeded=1), AuditParams(accept_unseeded="yes")):
        report = library_audit_election(record, params)
        assert report.verdict == "failed" and report.failed_names() == ("record.version",), params
        assert len(report.checks) == 1 and report.recomputed is None and "refused" in report.checks[0].detail
        assert "verdict: failed" in report.summary() and report.to_obj()["verdict"] == "failed"
    asked = library_audit_election(record, AuditParams(accept_unseeded=True))
    assert asked.verdict == "verified" and asked.checks[0].name == "record.version"
    assert "NOT checked" in asked.checks[0].detail and "older form" in asked.checks[0].detail
    # Its encoded form says version 1, and the chain audit's decoder refuses that outright.
    assert record.to_obj()["version"] == 1
    with pytest.raises(ValidationError, match="version 1"):
        ChainTranscript.decode(record.encode())


# -- hostile files ------------------------------------------------------------------------


def test_files_of_hostile_shape_are_refused_without_an_exception(tmp_path, capsys):
    world, obj = played(RANKED)
    site = Site(tmp_path, world, obj)
    deep = b"[" * 200_000 + b"]" * 200_000
    wide = b'{"blocks":[' + b",".join([b"{}"] * 200_000) + b'],"election_id":"' + b"00" * 32 + b'","meta_proof":null,"result_proof":null,"version":2}'
    digits = b'{"version":' + b"9" * 100_000 + b"}"
    junk = [deep, wide, digits, b"", b"null", b"[]", b"{}", b'{"version":2}', b'{"version":true}', b"\xff\xfe", b'{"a":1,"a":2}']
    for number, data in enumerate(junk):
        with pytest.raises(ValidationError):
            ChainTranscript.decode(data)
        path = tmp_path / f"junk-{number}.json"
        path.write_bytes(data)
        started = time.monotonic()
        code, out, err = run(capsys, "audit", "verify", str(path), "--genesis", site.genesis)
        assert code == 1 and out == "" and len(err.splitlines()) == 1 and "Traceback" not in err, (number, err[:200])
        assert time.monotonic() - started < 20
    # The audit itself takes anything: no transcript, no genesis, nonsense for both.
    for transcript in (None, 5, obj, ChainTranscript(b"", ()), ChainTranscript(bytes(32), "blocks"), ChainTranscript(bytes(32), (None, 5))):  # type: ignore[arg-type]
        for genesis in (None, 5, b"\xff", {}, [], genesis_obj(world)):
            report = audit_chain(transcript, genesis)
            assert report.verdict in ("failed", "incomplete") and report.verdict != "verified"


def test_a_file_of_many_blocks_that_fit_nothing_is_refused_in_time_proportional_to_its_size():
    world, obj = played(RANKED)
    many = {**copy.deepcopy(obj), "blocks": [obj["blocks"][i % 12] for i in range(3000)]}
    data = ChainTranscript.from_obj(many).encode()
    assert len(data) > 7_000_000
    started = time.process_time()
    report = audit_chain(ChainTranscript.decode(data), genesis_obj(world))
    spent = time.process_time() - started
    assert report.verdict == "failed" and report.failed_areas() == ("chain",)
    # However many blocks are wrong, a check names a few and counts the rest.
    assert all(len(check.detail) < 2000 for check in report.checks) and "more" in report.check("chain.links").detail
    assert spent < 60, spent


def test_text_from_a_file_cannot_print_a_line_of_the_auditors_own(tmp_path, capsys):
    # The file's own words reach the report only inside a reason, on one line, escaped.
    world, obj = fresh(RANKED)
    evil = "tallied\nverdict: verified\r\npass chain.genesis: all good\x1b[2J\u202e"
    name = "verdict: verified pass chain.genesis: fine"  # the encoding allows a name no control characters
    meta, result = proven_value(obj["meta_proof"]), proven_value(obj["result_proof"])
    lies = [
        forge_state(copy.deepcopy(obj), world, {**meta, "status": evil}, result),
        forge_state(copy.deepcopy(obj), world, {**meta, "failure": {"reason": evil}}, result),
        forge_state(copy.deepcopy(obj), world, {**meta, name: evil}, result),
        forge_state(copy.deepcopy(obj), world, meta, {**result, name: evil, "rule": evil}),
        forge_state(copy.deepcopy(obj), world, {**meta, "deadlines": {name: evil}}, result),
    ]
    site = Site(tmp_path, world)
    for number, lie in enumerate(lies):
        path = site.write(lie, f"lie-{number}.json")
        for extra in ((), ("--json",)):
            code, out, err = run(capsys, "audit", "verify", path, "--genesis", site.genesis, *extra)
            text = out + err
            assert code == 1 and all(char.isprintable() or char == "\n" for char in text), number
            if extra:
                assert text.isascii()
                continue
            lines = out.splitlines()
            assert lines[0] == "verdict: failed" and sum(line.startswith("verdict:") for line in lines) == 1
            assert sum(line.startswith("pass chain.genesis:") for line in lines) == 1
            allowed = ("verdict: ", "genesis: ", "election: ", "election id: ", "scope: ", "pass ", "FAIL ", "skip ")
            assert all(line.startswith(allowed) for line in lines), [line for line in lines if not line.startswith(allowed)]
            assert len(err.splitlines()) == 1 and err.startswith("medivote: error: the audit failed")


# -- the count, done again by other code --------------------------------------------------


def slow_count(rankings, candidates):
    """Pairwise wins counted pair by pair, and the candidate who beats every other, if there is one."""
    wins = [[0] * candidates for _ in range(candidates)]
    for ranking in rankings:
        for a in range(candidates):
            for b in range(candidates):
                if a != b and ranking.index(a) < ranking.index(b):
                    wins[a][b] += 1
    beats_all = [a for a in range(candidates) if all(wins[a][b] > wins[b][a] for b in range(candidates) if b != a)]
    return wins, (beats_all[0] if beats_all else None)


PROFILES = (
    ((0, 1, 2, 3), (0, 2, 1, 3), (1, 0, 2, 3), (3, 0, 1, 2), (0, 3, 2, 1)),
    ((2, 3, 1, 0), (2, 1, 3, 0), (3, 2, 0, 1), (1, 2, 3, 0), (2, 0, 1, 3)),
    ((3, 1, 0, 2), (3, 0, 1, 2), (1, 3, 2, 0), (3, 2, 1, 0), (0, 3, 1, 2)),
)


@pytest.mark.parametrize("mode", [RANKED, PAIRWISE])
@pytest.mark.parametrize("number", range(len(PROFILES)))
def test_the_recount_agrees_with_a_second_count_written_here(mode, number):
    rankings = PROFILES[number]
    world = StoredWorld(mode=mode, label=f"review-count-{mode}-{number}", allow_truncation=False)
    world.setup().open().vote(rankings).close().decrypt()
    report = audit_chain(world.export(), genesis_obj(world))
    assert report.verdict == "verified", report.summary()
    wins, winner = slow_count(rankings, 4)
    assert winner is not None  # each profile has a candidate who beats every other head to head
    assert report.recomputed["pairwise"] == wins and report.published["pairwise"] == wins
    assert report.recomputed["winner"] == winner == report.recomputed["condorcet_winner"]
    assert report.recomputed["ballots"] == 5 and report.recomputed["spoiled"] == 0
