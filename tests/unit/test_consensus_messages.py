"""Consensus messages, equivocation evidence and the sign guard."""

import copy
import os

import pytest

from medivote.chain.commit import PRECOMMIT, PREVOTE, SIG_TAG_VOTE, vote_sign_bytes
from medivote.chain.consensus import signguard as signguard_module
from medivote.chain.consensus.evidence import DuplicateVoteEvidence, verify_evidence
from medivote.chain.consensus.messages import (
    MAX_ROUND,
    PROPOSE,
    SIG_TAG_PROPOSAL,
    Proposal,
    Vote,
    proposal_sign_bytes,
    proposal_well_formed,
    sign_proposal,
    sign_vote,
    verify_proposal,
    verify_vote,
    vote_well_formed,
)
from medivote.chain.consensus.signguard import SignGuard, SignRecord
from medivote.chain.validators import Validator, ValidatorSet
from medivote.codec import MAX_SAFE_INT, canonical_bytes, canonical_loads
from medivote.crypto import sigs
from medivote.crypto.sigs import SigningKey
from medivote.errors import ConsensusError, StorageError

CHAIN = "test-chain"
KEY = SigningKey(b"\x01" * 32)
OTHER = SigningKey(b"\x02" * 32)
ID_A = b"\xaa" * 32
ID_B = b"\xbb" * 32


# -- votes ---------------------------------------------------------------------


@pytest.mark.parametrize("vote_type", [PREVOTE, PRECOMMIT])
@pytest.mark.parametrize("value_id", [ID_A, None])
def test_vote_sign_verify_round_trip(vote_type, value_id):
    vote = sign_vote(KEY, CHAIN, vote_type, 7, 3, value_id)
    assert verify_vote(vote, CHAIN)
    assert vote.validator == KEY.public_key
    # exactly the bytes and tag that commit certificates are verified with
    assert sigs.verify(KEY.public_key, SIG_TAG_VOTE, vote_sign_bytes(CHAIN, 7, 3, vote_type, value_id), vote.signature)
    assert Vote.from_obj(vote.to_obj()) == vote
    assert Vote.from_obj(canonical_loads(canonical_bytes(vote.to_obj()))) == vote


def test_vote_tampering_with_any_field_fails_verification():
    vote = sign_vote(KEY, CHAIN, PREVOTE, 7, 3, ID_A)
    fields = dict(type=vote.type, height=7, round=3, value_id=ID_A, validator=vote.validator, signature=vote.signature)
    changes = [
        dict(type=PRECOMMIT),
        dict(height=8),
        dict(round=4),
        dict(value_id=ID_B),
        dict(value_id=None),
        dict(validator=OTHER.public_key),
        dict(signature=vote.signature[:-1] + bytes([vote.signature[-1] ^ 1])),
    ]
    for change in changes:
        assert not verify_vote(Vote(**{**fields, **change}), CHAIN), change
    assert not verify_vote(vote, "other-chain")
    assert not verify_vote(vote, "")


def test_vote_signature_is_not_a_proposal_signature():
    # The same key and numbers under the proposal tag do not make a vote, and vice versa.
    proposal = sign_proposal(KEY, CHAIN, 7, 3, b"value", ID_A)
    as_vote = Vote(PREVOTE, 7, 3, ID_A, KEY.public_key, proposal.signature)
    assert not verify_vote(as_vote, CHAIN)
    vote = sign_vote(KEY, CHAIN, PREVOTE, 7, 3, ID_A)
    as_proposal = Proposal(7, 3, b"value", -1, KEY.public_key, vote.signature)
    assert not verify_proposal(as_proposal, CHAIN, ID_A)
    # proposals have a signature tag of their own
    assert SIG_TAG_PROPOSAL != SIG_TAG_VOTE
    signed = proposal_sign_bytes(CHAIN, 7, 3, ID_A, -1)
    assert sigs.verify(KEY.public_key, SIG_TAG_PROPOSAL, signed, proposal.signature)
    assert not sigs.verify(KEY.public_key, SIG_TAG_VOTE, signed, proposal.signature)


@pytest.mark.parametrize(
    "fields",
    [
        dict(type="commit"),
        dict(type=1),
        dict(height=-1),
        dict(height=True),
        dict(height=MAX_SAFE_INT + 1),
        dict(height="7"),
        dict(round=-1),
        dict(round=MAX_ROUND + 1),
        dict(round=False),
        dict(value_id=b"short"),
        dict(value_id="aa" * 32),
        dict(value_id=bytearray(32)),
        dict(validator=b"x" * 31),
        dict(validator=None),
        dict(signature=b"x" * 63),
        dict(signature="s"),
    ],
)
def test_verify_vote_returns_false_on_hostile_input_and_never_raises(fields):
    vote = sign_vote(KEY, CHAIN, PREVOTE, 7, 3, ID_A)
    base = dict(type=vote.type, height=7, round=3, value_id=ID_A, validator=vote.validator, signature=vote.signature)
    assert verify_vote(Vote(**{**base, **fields}), CHAIN) is False
    # the structural check alone already says so (it guards code that runs before the signature check)
    assert vote_well_formed(Vote(**{**base, **fields})) is False
    assert vote_well_formed(vote) is True and vote_well_formed(Vote(**{**base, "value_id": None})) is True


def test_verify_vote_rejects_other_types():
    for junk in (None, 1, "vote", {"type": PREVOTE}, sign_proposal(KEY, CHAIN, 1, 0, b"v", ID_A)):
        assert verify_vote(junk, CHAIN) is False
    vote = sign_vote(KEY, CHAIN, PREVOTE, 7, 3, ID_A)
    assert verify_vote(vote, None) is False  # type: ignore[arg-type]
    assert verify_vote(vote, "\ud800") is False


@pytest.mark.parametrize(
    "mutate",
    [
        lambda o: o.pop("round"),
        lambda o: o.update(extra=1),
        lambda o: o.update(type="vote"),
        lambda o: o.update(type=3),
        lambda o: o.update(height=-1),
        lambda o: o.update(height=True),
        lambda o: o.update(height=1.0),
        lambda o: o.update(height=MAX_SAFE_INT + 1),
        lambda o: o.update(round=-1),
        lambda o: o.update(round=True),
        lambda o: o.update(round=MAX_ROUND + 1),
        lambda o: o.update(value_id="aa"),
        lambda o: o.update(value_id="AA" * 32),
        lambda o: o.update(value_id=0),
        lambda o: o.update(validator="zz" * 32),
        lambda o: o.update(validator="aa" * 33),
        lambda o: o.update(signature="aa" * 63),
        lambda o: o.update(signature=None),
    ],
)
def test_vote_decoding_is_strict(mutate):
    obj = sign_vote(KEY, CHAIN, PREVOTE, 7, 3, ID_A).to_obj()
    mutate(obj)
    with pytest.raises(ConsensusError):
        Vote.from_obj(obj)


def test_vote_decoding_rejects_non_objects():
    for junk in (None, [], "vote", 3):
        with pytest.raises(ConsensusError):
            Vote.from_obj(junk)


@pytest.mark.parametrize(
    "kwargs",
    [
        dict(chain_id=""),
        dict(vote_type="other"),
        dict(height=-1),
        dict(height=True),
        dict(round_=-1),
        dict(round_=MAX_ROUND + 1),
        dict(value_id=b"short"),
    ],
)
def test_sign_vote_refuses_unsignable_parameters(kwargs):
    args = dict(chain_id=CHAIN, vote_type=PREVOTE, height=7, round_=3, value_id=ID_A)
    args.update(kwargs)
    with pytest.raises(ConsensusError):
        sign_vote(KEY, **args)


# -- proposals -----------------------------------------------------------------


def test_proposal_sign_verify_round_trip():
    proposal = sign_proposal(KEY, CHAIN, 7, 3, b"a block", ID_A, valid_round=1)
    assert verify_proposal(proposal, CHAIN, ID_A)
    assert proposal.proposer == KEY.public_key and proposal.valid_round == 1
    assert sigs.verify(KEY.public_key, SIG_TAG_PROPOSAL, proposal_sign_bytes(CHAIN, 7, 3, ID_A, 1), proposal.signature)
    assert Proposal.from_obj(proposal.to_obj()) == proposal
    assert Proposal.from_obj(canonical_loads(canonical_bytes(proposal.to_obj()))) == proposal
    fresh = sign_proposal(KEY, CHAIN, 7, 0, b"", ID_A)
    assert fresh.valid_round == -1 and verify_proposal(fresh, CHAIN, ID_A)
    assert Proposal.from_obj(fresh.to_obj()) == fresh


def test_proposal_tampering_with_any_signed_field_fails_verification():
    proposal = sign_proposal(KEY, CHAIN, 7, 3, b"a block", ID_A, valid_round=1)
    fields = dict(height=7, round=3, value=b"a block", valid_round=1, proposer=KEY.public_key, signature=proposal.signature)
    for change in (
        dict(height=8),
        dict(round=4),
        dict(valid_round=-1),
        dict(valid_round=2),
        dict(proposer=OTHER.public_key),
        dict(signature=proposal.signature[:-1] + bytes([proposal.signature[-1] ^ 1])),
    ):
        assert not verify_proposal(Proposal(**{**fields, **change}), CHAIN, ID_A), change
    # the value is bound through its id: a different id (a different value) does not verify
    assert not verify_proposal(proposal, CHAIN, ID_B)
    assert not verify_proposal(proposal, "other-chain", ID_A)


@pytest.mark.parametrize(
    "fields",
    [
        dict(height=-1),
        dict(height=True),
        dict(round=-1),
        dict(round=MAX_ROUND + 1),
        dict(valid_round=3),  # must be earlier than the round
        dict(valid_round=-2),
        dict(valid_round=True),
        dict(value="text"),
        dict(value=bytearray(b"v")),
        dict(value=b"x" * 101),  # over the limit given below
        dict(proposer=b"x" * 31),
        dict(signature=b"x" * 65),
    ],
)
def test_verify_proposal_returns_false_on_hostile_input_and_never_raises(fields):
    proposal = sign_proposal(KEY, CHAIN, 7, 3, b"v", ID_A, valid_round=1)
    base = dict(height=7, round=3, value=b"v", valid_round=1, proposer=KEY.public_key, signature=proposal.signature)
    assert verify_proposal(Proposal(**{**base, **fields}), CHAIN, ID_A, max_value_bytes=100) is False
    assert proposal_well_formed(Proposal(**{**base, **fields}), 100) is False
    assert proposal_well_formed(proposal, 100) is True
    assert proposal_well_formed(Proposal(**{**base, "value": b"x" * 100}), 100) is True


def test_verify_proposal_rejects_bad_value_ids_and_other_types():
    proposal = sign_proposal(KEY, CHAIN, 7, 3, b"v", ID_A)
    for bad_id in (None, b"short", "aa" * 32, 5):
        assert verify_proposal(proposal, CHAIN, bad_id) is False
    for junk in (None, 1, sign_vote(KEY, CHAIN, PREVOTE, 7, 3, ID_A)):
        assert verify_proposal(junk, CHAIN, ID_A) is False
    assert verify_proposal(proposal, "", ID_A) is False
    assert verify_proposal(proposal, "\ud800", ID_A) is False


@pytest.mark.parametrize(
    "mutate",
    [
        lambda o: o.pop("value"),
        lambda o: o.update(extra=1),
        lambda o: o.update(height=-1),
        lambda o: o.update(height=True),
        lambda o: o.update(round=-1),
        lambda o: o.update(round=True),
        lambda o: o.update(valid_round=3),
        lambda o: o.update(valid_round=-2),
        lambda o: o.update(valid_round=False),
        lambda o: o.update(valid_round=None),
        lambda o: o.update(value="zz"),
        lambda o: o.update(value="ABCD"),
        lambda o: o.update(value="a"),
        lambda o: o.update(value=5),
        lambda o: o.update(value="aa" * 101),  # over the limit given below
        lambda o: o.update(proposer="aa" * 31),
        lambda o: o.update(signature="aa" * 65),
        lambda o: o.update(signature=[]),
    ],
)
def test_proposal_decoding_is_strict(mutate):
    obj = sign_proposal(KEY, CHAIN, 7, 3, b"x" * 100, ID_A, valid_round=1).to_obj()
    assert Proposal.from_obj(obj, max_value_bytes=100)
    mutate(obj)
    with pytest.raises(ConsensusError):
        Proposal.from_obj(obj, max_value_bytes=100)


def test_proposal_sign_bytes_refuses_unsignable_parameters():
    for kwargs in (
        dict(chain_id=""),
        dict(height=-1),
        dict(round_=-1),
        dict(valid_round=3),
        dict(valid_round=-2),
        dict(value_id=b"short"),
    ):
        args = dict(chain_id=CHAIN, height=7, round_=3, value_id=ID_A, valid_round=-1)
        args.update(kwargs)
        with pytest.raises(ConsensusError):
            proposal_sign_bytes(**args)
    with pytest.raises(ConsensusError):
        sign_proposal(KEY, CHAIN, 7, 3, "not bytes", ID_A)  # type: ignore[arg-type]


# -- evidence ------------------------------------------------------------------


def _validators():
    return ValidatorSet([Validator(KEY.public_key), Validator(OTHER.public_key)])


def test_evidence_verifies_and_is_canonical():
    a = sign_vote(KEY, CHAIN, PREVOTE, 7, 3, ID_A)
    b = sign_vote(KEY, CHAIN, PREVOTE, 7, 3, ID_B)
    nil = sign_vote(KEY, CHAIN, PREVOTE, 7, 3, None)
    evidence = DuplicateVoteEvidence.of(b, a)
    assert evidence == DuplicateVoteEvidence.of(a, b)  # one form whatever the arrival order
    assert (evidence.vote_a, evidence.vote_b) == (a, b) and evidence.validator == KEY.public_key
    assert verify_evidence(evidence, _validators(), CHAIN)
    assert DuplicateVoteEvidence.of(a, nil).vote_a == nil  # nil sorts first
    assert verify_evidence(DuplicateVoteEvidence.of(a, nil), _validators(), CHAIN)
    assert DuplicateVoteEvidence.from_obj(evidence.to_obj()) == evidence
    assert verify_evidence(DuplicateVoteEvidence.from_obj(canonical_loads(canonical_bytes(evidence.to_obj()))), _validators(), CHAIN)


def test_evidence_rejections():
    vs = _validators()
    a = sign_vote(KEY, CHAIN, PREVOTE, 7, 3, ID_A)
    b = sign_vote(KEY, CHAIN, PREVOTE, 7, 3, ID_B)
    good = DuplicateVoteEvidence(a, b)
    assert verify_evidence(good, vs, CHAIN)
    # not canonical order: the same offence must not have two encodings
    assert not verify_evidence(DuplicateVoteEvidence(b, a), vs, CHAIN)
    # the same vote twice proves nothing
    assert not verify_evidence(DuplicateVoteEvidence(a, a), vs, CHAIN)
    # two valid signatures over the same vote content prove nothing either
    assert not verify_evidence(DuplicateVoteEvidence(a, copy.copy(a)), vs, CHAIN)
    # votes that do not conflict: different validator, height, round or type
    for other in (
        sign_vote(OTHER, CHAIN, PREVOTE, 7, 3, ID_B),
        sign_vote(KEY, CHAIN, PREVOTE, 8, 3, ID_B),
        sign_vote(KEY, CHAIN, PREVOTE, 7, 4, ID_B),
        sign_vote(KEY, CHAIN, PRECOMMIT, 7, 3, ID_B),
    ):
        assert not verify_evidence(DuplicateVoteEvidence(a, other), vs, CHAIN)
    # a forged second vote: the accused did not sign it
    forged = Vote(PREVOTE, 7, 3, ID_B, KEY.public_key, sign_vote(OTHER, CHAIN, PREVOTE, 7, 3, ID_B).signature)
    assert not verify_evidence(DuplicateVoteEvidence(a, forged), vs, CHAIN)
    forged_first = Vote(PREVOTE, 7, 3, ID_A, KEY.public_key, b.signature)
    assert not verify_evidence(DuplicateVoteEvidence(forged_first, b), vs, CHAIN)
    # wrong chain, or a signer that is not a validator
    assert not verify_evidence(good, vs, "other-chain")
    assert not verify_evidence(good, ValidatorSet([Validator(OTHER.public_key)]), CHAIN)
    # junk
    for junk in (None, (a, b), a):
        assert not verify_evidence(junk, vs, CHAIN)
    assert not verify_evidence(good, None, CHAIN)  # type: ignore[arg-type]
    assert not verify_evidence(DuplicateVoteEvidence(a, None), vs, CHAIN)  # type: ignore[arg-type]
    malformed = Vote(PREVOTE, 7, 3, b"short", KEY.public_key, b.signature)
    assert not verify_evidence(DuplicateVoteEvidence(a, malformed), vs, CHAIN)


def test_evidence_decoding_is_strict():
    a = sign_vote(KEY, CHAIN, PREVOTE, 7, 3, ID_A)
    b = sign_vote(KEY, CHAIN, PREVOTE, 7, 3, ID_B)
    obj = DuplicateVoteEvidence(a, b).to_obj()
    for bad in (None, [], {"vote_a": obj["vote_a"]}, {**obj, "extra": 1}, {"vote_a": obj["vote_a"], "vote_b": {}}):
        with pytest.raises(ConsensusError):
            DuplicateVoteEvidence.from_obj(bad)
    with pytest.raises(ConsensusError):
        DuplicateVoteEvidence.of(a, "not a vote")  # type: ignore[arg-type]


# -- sign guard ----------------------------------------------------------------

D1 = b"\x01" * 32
D2 = b"\x02" * 32


@pytest.fixture(params=["memory", "file"])
def guard_factory(request, tmp_path):
    """Both kinds of guard obey the same rules."""
    path = None if request.param == "memory" else tmp_path / "guard.json"
    return lambda: SignGuard(path)


def test_guard_allows_progress_and_identical_resigning(guard_factory):
    guard = guard_factory()
    assert guard.last is None
    assert guard.authorize(5, 0, PROPOSE, D1)
    assert guard.last == SignRecord(5, 0, PROPOSE, D1)
    assert guard.authorize(5, 0, PROPOSE, D1)  # the identical message again
    assert guard.authorize(5, 0, PREVOTE, D1)
    assert guard.authorize(5, 0, PRECOMMIT, D2)
    assert guard.authorize(5, 0, PRECOMMIT, D2)
    assert guard.authorize(5, 1, PREVOTE, D1)  # a later round may skip steps
    assert guard.authorize(6, 0, PROPOSE, D2)  # a later height
    assert guard.last == SignRecord(6, 0, PROPOSE, D2)


def test_guard_refuses_conflicts_and_regressions(guard_factory):
    guard = guard_factory()
    assert guard.authorize(5, 2, PREVOTE, D1)
    record = guard.last
    assert not guard.authorize(5, 2, PREVOTE, D2)  # a different vote for the same slot
    assert not guard.authorize(5, 2, PROPOSE, D1)  # an earlier step of the same round
    assert not guard.authorize(5, 2, PROPOSE, D2)
    assert not guard.authorize(5, 1, PRECOMMIT, D1)  # an earlier round, even the same digest
    assert not guard.authorize(4, 9, PRECOMMIT, D1)  # an earlier height
    assert guard.last == record  # refusals record nothing
    assert guard.authorize(5, 2, PRECOMMIT, D2)
    assert not guard.authorize(5, 2, PRECOMMIT, D1)
    assert not guard.authorize(5, 2, PREVOTE, D1)  # no longer the last record: cannot be confirmed


@pytest.mark.parametrize(
    "args",
    [
        (-1, 0, PREVOTE, D1),
        (True, 0, PREVOTE, D1),
        (5, -1, PREVOTE, D1),
        (5, True, PREVOTE, D1),
        (5, MAX_ROUND + 1, PREVOTE, D1),
        (5, 0, "commit", D1),
        (5, 0, 1, D1),
        (5, 0, PREVOTE, b"short"),
        (5, 0, PREVOTE, "aa" * 32),
        (MAX_SAFE_INT + 1, 0, PREVOTE, D1),
    ],
)
def test_guard_refuses_malformed_requests(guard_factory, args):
    guard = guard_factory()
    assert guard.authorize(*args) is False
    assert guard.would_allow(*args) is False
    assert guard.last is None


def test_guard_would_allow_changes_nothing(tmp_path):
    path = tmp_path / "guard.json"
    guard = SignGuard(path)
    assert guard.would_allow(5, 0, PREVOTE, D1)
    assert guard.last is None and not path.exists()


def test_guard_survives_a_restart(tmp_path):
    path = tmp_path / "guard.json"
    assert SignGuard(path).authorize(5, 2, PRECOMMIT, D1)
    reloaded = SignGuard(path)  # a new process
    assert reloaded.last == SignRecord(5, 2, PRECOMMIT, D1) and reloaded.path == str(path)
    assert not reloaded.authorize(5, 2, PRECOMMIT, D2)  # the conflicting signature is still refused
    assert not reloaded.authorize(5, 2, PREVOTE, D2)
    assert not reloaded.authorize(5, 1, PRECOMMIT, D2)
    assert reloaded.authorize(5, 2, PRECOMMIT, D1)  # the identical one is still fine
    assert reloaded.authorize(5, 3, PREVOTE, D2)
    assert SignGuard(path).last == SignRecord(5, 3, PREVOTE, D2)
    # the memory-only guard, by contrast, forgets
    memory = SignGuard(None)
    assert memory.authorize(5, 2, PRECOMMIT, D1) and memory.path is None
    assert SignGuard(None).authorize(5, 2, PRECOMMIT, D2)


def test_guard_file_is_canonical_and_leaves_no_temporary_file(tmp_path):
    path = tmp_path / "guard.json"
    guard = SignGuard(path)
    guard.authorize(5, 2, PREVOTE, D1)
    guard.authorize(5, 2, PRECOMMIT, D2)
    # the lock file (added by the review: two processes must not share a guard) stays; no temporary file does
    assert sorted(p.name for p in tmp_path.iterdir()) == ["guard.json", "guard.json.lock"]
    obj = canonical_loads(path.read_bytes())
    assert obj == {"digest": D2.hex(), "height": 5, "round": 2, "step": PRECOMMIT, "version": 1}
    assert (path.stat().st_mode & 0o077) == 0  # not readable by other users


def test_guard_record_is_durable_before_authorize_returns(tmp_path, monkeypatch):
    """The order must be: write the temporary file, fsync it, rename it over the
    record, fsync the directory, and only then say yes."""
    path = tmp_path / "guard.json"
    guard = SignGuard(path)
    events = []
    real_fsync, real_replace = os.fsync, os.replace

    def fsync(fd):
        events.append(("fsync", "dir" if os.path.isdir(f"/proc/self/fd/{fd}") else "file"))
        real_fsync(fd)

    def replace(src, dst):
        # the complete new record must already be in the temporary file
        with open(src, "rb") as handle:
            assert SignRecord.from_obj(canonical_loads(handle.read())) == SignRecord(5, 0, PREVOTE, D1)
        events.append(("replace", os.path.basename(dst)))
        real_replace(src, dst)

    monkeypatch.setattr(signguard_module.os, "fsync", fsync)
    monkeypatch.setattr(signguard_module.os, "replace", replace)
    assert guard.authorize(5, 0, PREVOTE, D1)
    # (Review: after the record is durable, the first signature also notes in the lock file
    # that this guard has signed, so that a record that later goes missing is not a fresh start.)
    assert events == [("fsync", "file"), ("replace", "guard.json"), ("fsync", "dir"), ("fsync", "file")]
    events.clear()
    assert guard.authorize(5, 0, PREVOTE, D1)  # identical: already durable, nothing to write
    assert not guard.authorize(5, 0, PREVOTE, D2)
    assert events == []


@pytest.mark.parametrize("failing", ["open", "write", "fsync", "replace"])
def test_guard_refuses_to_authorize_when_the_record_cannot_be_written(tmp_path, monkeypatch, failing):
    path = tmp_path / "guard.json"
    guard = SignGuard(path)
    assert guard.authorize(5, 0, PREVOTE, D1)

    def fail(*args, **kwargs):
        raise OSError("disk failure")

    monkeypatch.setattr(signguard_module.os, failing, fail)
    with pytest.raises(StorageError):
        guard.authorize(5, 0, PRECOMMIT, D2)
    monkeypatch.undo()
    # nothing was authorized: memory and disk still hold the old record, no litter
    assert guard.last == SignRecord(5, 0, PREVOTE, D1)
    assert SignGuard(path).last == SignRecord(5, 0, PREVOTE, D1)
    # the lock file (added by the review: two processes must not share a guard) stays; no temporary file does
    assert sorted(p.name for p in tmp_path.iterdir()) == ["guard.json", "guard.json.lock"]
    assert guard.authorize(5, 0, PRECOMMIT, D2)  # works again once the disk does


def test_guard_does_not_authorize_if_the_directory_cannot_be_synced(tmp_path, monkeypatch):
    path = tmp_path / "guard.json"
    guard = SignGuard(path)
    real_fsync = os.fsync

    def fsync(fd):
        if os.path.isdir(f"/proc/self/fd/{fd}"):
            raise OSError("cannot sync directory")
        real_fsync(fd)

    monkeypatch.setattr(signguard_module.os, "fsync", fsync)
    with pytest.raises(StorageError):
        guard.authorize(5, 0, PREVOTE, D1)
    assert guard.last is None  # the caller was told no, so it did not sign


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"not json",
        b'{"digest":"' + b"01" * 32 + b'","height":5,"round":0,"step":"prevote"}',  # no version
        b'{"digest":"' + b"01" * 32 + b'","height":5,"round":0,"step":"prevote","version":2}',
        b'{"digest":"' + b"01" * 32 + b'","height":5,"round":0,"step":"prevote","version":true}',
        b'{"digest":"' + b"01" * 32 + b'","height":5,"round":0,"step":"commit","version":1}',
        b'{"digest":"' + b"01" * 32 + b'","height":-5,"round":0,"step":"prevote","version":1}',
        b'{"digest":"' + b"01" * 32 + b'","height":true,"round":0,"step":"prevote","version":1}',
        b'{"digest":"' + b"01" * 32 + b'","height":5,"round":-1,"step":"prevote","version":1}',
        b'{"digest":"' + b"01" * 31 + b'","height":5,"round":0,"step":"prevote","version":1}',
        b'{"digest":"' + b"01" * 32 + b'","extra":1,"height":5,"round":0,"step":"prevote","version":1}',
        b'{"digest":"' + b"01" * 32 + b'", "height":5,"round":0,"step":"prevote","version":1}',  # not canonical
        b'[1]',
        b'{"digest":"' + b"01" * 32 + b'","height":5,"round":0,"step":"prevote","version":1}' + b" " * 5000,
    ],
)
def test_guard_refuses_to_load_a_corrupt_file(tmp_path, content):
    """A guard that treated a damaged file as empty would allow a double sign."""
    path = tmp_path / "guard.json"
    path.write_bytes(content)
    with pytest.raises(StorageError):
        SignGuard(path)


def test_guard_refuses_to_load_an_unreadable_path(tmp_path):
    with pytest.raises(StorageError):
        SignGuard(tmp_path)  # a directory, not a file


def test_guard_reads_only_a_bounded_part_of_an_oversized_file(tmp_path, monkeypatch):
    path = tmp_path / "guard.json"
    path.write_bytes(b"x" * 200_000)
    seen = []
    real = signguard_module.canonical_loads

    def spy(data, limit):
        seen.append((len(data), limit))
        return real(data, limit)

    monkeypatch.setattr(signguard_module, "canonical_loads", spy)
    with pytest.raises(StorageError):
        SignGuard(path)
    assert seen == [(4097, 4096)]


def test_guard_ignores_a_leftover_temporary_file(tmp_path):
    # A crash between writing the temporary file and the rename leaves the old record in force.
    path = tmp_path / "guard.json"
    SignGuard(path).authorize(5, 0, PREVOTE, D1)
    (tmp_path / "guard.json.tmp").write_bytes(canonical_bytes(SignRecord(5, 0, PRECOMMIT, D2).to_obj()))
    guard = SignGuard(path)
    assert guard.last == SignRecord(5, 0, PREVOTE, D1)
    assert guard.authorize(5, 0, PRECOMMIT, D1)
    assert SignGuard(path).last == SignRecord(5, 0, PRECOMMIT, D1)
