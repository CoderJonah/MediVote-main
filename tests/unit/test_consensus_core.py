"""The consensus state machine, rule by rule, against Algorithm 1 of
"The latest gossip on BFT consensus".  Test names carry the pseudocode lines
they check.  Cores are driven by hand here; randomized runs over a simulated
network are in test_consensus_sim.py.
"""

import pytest

from medivote.chain.commit import PRECOMMIT, PREVOTE, SIG_TAG_VOTE, verify_commit, vote_sign_bytes
from medivote.chain.consensus import core as core_module
from medivote.chain.consensus.core import (
    MAX_PROPOSALS_PER_ROUND,
    Broadcast,
    ConsensusCore,
    Decide,
    ScheduleTimeout,
    Timeout,
    TimeoutConfig,
)
from medivote.chain.consensus.evidence import verify_evidence
from medivote.chain.consensus.messages import (
    PROPOSE,
    Proposal,
    Vote,
    sign_proposal,
    sign_vote,
    verify_proposal,
    verify_vote,
)
from medivote.chain.consensus.signguard import SignGuard
from medivote.chain.validators import Validator, ValidatorSet
from medivote.codec import tagged_hash
from medivote.crypto.sigs import SigningKey
from medivote.errors import ConsensusError, StorageError

CHAIN = "test-chain"
HEIGHT = 8
TIMEOUTS = TimeoutConfig(propose_ms=300, prevote_ms=200, precommit_ms=100, delta_ms=50)

V1 = b"ok:one"
V2 = b"ok:two"
V3 = b"ok:three"
BAD = b"no:invalid"  # has an id, fails validation
JUNK = b"??"  # no id at all


def vid(value):
    return None if value is None else tagged_hash("test/value", value)


class App:
    """Values starting ``ok:`` are valid, ``no:`` invalid, anything else malformed."""

    def __init__(self, name="app"):
        self.name = name
        self.made = 0
        self.validated = []

    def make_value(self, height, round_):
        self.made += 1
        return b"ok:%s:%d:%d:%d" % (self.name.encode(), height, round_, self.made)

    def value_id(self, value):
        return vid(value) if value[:3] in (b"ok:", b"no:") else None

    def validate_value(self, height, round_, value):
        self.validated.append((height, round_, value))
        return value.startswith(b"ok:")


class Bench:
    """``n`` validators in proposer order: validator ``i`` proposes round ``i`` (mod n)."""

    def __init__(self, n=4, powers=None, height=HEIGHT):
        self.n = n
        self.height = height
        keys = sorted((SigningKey(bytes([i + 1]) * 32) for i in range(n)), key=lambda k: k.public_key)
        # rotate so that keys[r % n] is the proposer of round r at this height
        self.keys = [keys[(height + i) % n] for i in range(n)]
        powers = powers or [1] * n
        self.validators = ValidatorSet([Validator(self.keys[i].public_key, powers[i]) for i in range(n)])
        assert all(self.validators.proposer(height, r) == self.keys[r % n].public_key for r in range(2 * n))
        self.apps = {}

    def pk(self, i):
        return self.keys[i].public_key

    def core(self, i, **kwargs):
        """A core for validator ``i`` (``None``: an observer without a key)."""
        self.apps[i] = app = kwargs.pop("app", None) or App(f"v{i}")
        kwargs.setdefault("timeouts", TIMEOUTS)
        return ConsensusCore(
            chain_id=CHAIN,
            height=self.height,
            validators=self.validators,
            key=None if i is None else self.keys[i],
            app=app,
            **kwargs,
        )

    def started(self, i, **kwargs):
        core = self.core(i, **kwargs)
        core.start()
        return core

    def proposal(self, round_, value, valid_round=-1, signer=None, value_id=None, height=None, chain=CHAIN):
        key = self.keys[round_ % self.n if signer is None else signer]
        return sign_proposal(
            key, chain, self.height if height is None else height, round_, value,
            value_id or vid(value) or b"\x00" * 32, valid_round,
        )

    def vote(self, i, vote_type, round_, value, height=None, chain=CHAIN):
        value_id = value if value is None or len(value) == 32 else vid(value)
        return sign_vote(self.keys[i], chain, vote_type, self.height if height is None else height, round_, value_id)

    def prevote(self, i, round_, value, **kwargs):
        return self.vote(i, PREVOTE, round_, value, **kwargs)

    def precommit(self, i, round_, value, **kwargs):
        return self.vote(i, PRECOMMIT, round_, value, **kwargs)

    def feed(self, core, *messages):
        """Deliver messages in order and return every action produced."""
        actions = []
        for message in messages:
            if isinstance(message, Proposal):
                actions += core.on_proposal(message)
            elif isinstance(message, Vote):
                actions += core.on_vote(message)
            else:
                actions += core.on_timeout(message)
        return actions


def sent(actions, kind=None, vote_type=None):
    out = [a.message for a in actions if isinstance(a, Broadcast)]
    if kind is not None:
        out = [m for m in out if isinstance(m, kind)]
    if vote_type is not None:
        out = [m for m in out if m.type == vote_type]
    return out


def timers(actions):
    return [(a.timeout, a.delay_ms) for a in actions if isinstance(a, ScheduleTimeout)]


def decisions(actions):
    return [a.decision for a in actions if isinstance(a, Decide)]


def one_vote(actions, vote_type):
    votes = sent(actions, Vote, vote_type)
    assert len(votes) == 1, votes
    return votes[0]


def propose_timeout(round_):
    return Timeout(HEIGHT, round_, PROPOSE)


def prevote_timeout(round_):
    return Timeout(HEIGHT, round_, PREVOTE)


def precommit_timeout(round_):
    return Timeout(HEIGHT, round_, PRECOMMIT)


def enter_round(bench, core, round_, via=(2, 3)):
    """Move ``core`` to ``round_`` with the skip rule [L55]: nil precommits from two validators."""
    actions = bench.feed(core, *(bench.precommit(i, round_, None) for i in via))
    assert core.round == round_ and core.step == PROPOSE
    return actions


def lock(bench, core, round_, value, voters=(1, 2, 3)):
    """Give ``core`` the proposal for ``value`` and a quorum of prevotes: it locks and precommits."""
    actions = bench.feed(core, bench.proposal(round_, value), *(bench.prevote(i, round_, value) for i in voters))
    assert core.locked_round == round_ and core.locked_value == value
    return actions


# -- StartRound [L11-21] -----------------------------------------------------------


def test_L14_19_proposer_broadcasts_a_fresh_value_then_prevotes_it():
    bench = Bench()
    core = bench.core(0)
    assert core.round == -1
    actions = core.start()
    (proposal,) = sent(actions, Proposal)
    assert (proposal.height, proposal.round, proposal.valid_round) == (HEIGHT, 0, -1)
    assert proposal.proposer == bench.pk(0) and proposal.value.startswith(b"ok:v0")
    assert verify_proposal(proposal, CHAIN, vid(proposal.value))
    prevote = one_vote(actions, PREVOTE)  # [L22-24] applied to its own proposal
    assert prevote.value_id == vid(proposal.value) and verify_vote(prevote, CHAIN)
    assert timers(actions) == []  # [L20-21] the proposer does not wait for itself
    assert (core.round, core.step) == (0, PREVOTE)
    assert core.start() == []  # starting twice does nothing


def test_L20_21_non_proposer_schedules_the_propose_timeout():
    bench = Bench()
    core = bench.core(1)
    actions = core.start()
    assert actions == [ScheduleTimeout(propose_timeout(0), 300)]
    assert (core.round, core.step) == (0, PROPOSE)


def test_timeouts_grow_with_the_round():
    config = TimeoutConfig(propose_ms=300, prevote_ms=200, precommit_ms=100, delta_ms=50)
    assert [config.delay_ms(PROPOSE, r) for r in (0, 1, 4)] == [300, 350, 500]
    assert config.delay_ms(PREVOTE, 2) == 300 and config.delay_ms(PRECOMMIT, 2) == 200
    for bad in (dict(propose_ms=0), dict(prevote_ms=-1), dict(delta_ms=0), dict(precommit_ms=True), dict(delta_ms=1.5)):
        with pytest.raises(ConsensusError):
            TimeoutConfig(**bad)
    with pytest.raises(ConsensusError):
        config.delay_ms("commit", 0)
    bench = Bench()
    core = bench.started(1)
    actions = enter_round(bench, core, 2)
    assert (propose_timeout(2), 400) in timers(actions)


def test_a_proposer_that_cannot_build_a_value_still_sets_a_timer():
    class Broken(App):
        def make_value(self, height, round_):
            return JUNK  # value_id() is None for this

    bench = Bench()
    core = bench.core(0, app=Broken())
    actions = core.start()
    assert sent(actions) == [] and timers(actions) == [(propose_timeout(0), 300)]

    class TooBig(App):
        def make_value(self, height, round_):
            return b"ok:" + b"x" * 100

    core = bench.core(0, app=TooBig(), max_value_bytes=50)
    actions = core.start()
    assert sent(actions) == [] and timers(actions) == [(propose_timeout(0), 300)]


# -- prevote on a fresh proposal [L22-27] ---------------------------------------------


def test_L22_24_prevote_for_a_valid_proposal():
    bench = Bench()
    core = bench.started(1)
    actions = core.on_proposal(bench.proposal(0, V1))
    vote = one_vote(actions, PREVOTE)
    assert (vote.round, vote.value_id, vote.validator) == (0, vid(V1), bench.pk(1))
    assert core.step == PREVOTE
    assert bench.apps[1].validated == [(HEIGHT, 0, V1)]


def test_L25_26_prevote_nil_for_an_invalid_proposal():
    bench = Bench()
    core = bench.started(1)
    actions = core.on_proposal(bench.proposal(0, BAD))
    assert one_vote(actions, PREVOTE).value_id is None
    assert core.step == PREVOTE


def test_L22_only_one_prevote_per_round_even_if_the_proposer_equivocates():
    bench = Bench()
    core = bench.started(1)
    first = core.on_proposal(bench.proposal(0, V1))
    second = core.on_proposal(bench.proposal(0, V2))
    assert one_vote(first, PREVOTE).value_id == vid(V1)
    assert sent(second) == []


def test_L22_proposal_must_come_from_the_proposer_of_its_round():
    bench = Bench()
    core = bench.started(1)
    for signer in (1, 2, 3):  # validators, but not the proposer of round 0
        assert core.on_proposal(bench.proposal(0, V1, signer=signer)) == []
    assert core.step == PROPOSE and core.messages() == ()
    # a proposal for round 1 signed by the round-0 proposer is not accepted for round 1 either
    assert core.on_proposal(bench.proposal(1, V1, signer=0)) == []
    assert core.messages() == ()


def test_L23_locked_validator_prevotes_nil_for_a_different_fresh_value():
    bench = Bench()
    core = bench.started(2)
    lock(bench, core, 0, V1, voters=(0, 1, 3))
    enter_round(bench, core, 1, via=(0, 3))
    actions = core.on_proposal(bench.proposal(1, V2))
    assert one_vote(actions, PREVOTE).value_id is None  # locked on V1: not V2
    assert core.locked_value == V1 and core.locked_round == 0


def test_L23_locked_validator_prevotes_its_locked_value_again():
    bench = Bench()
    core = bench.started(2)
    lock(bench, core, 0, V1, voters=(0, 1, 3))
    enter_round(bench, core, 1, via=(0, 3))
    actions = core.on_proposal(bench.proposal(1, V1))  # the same value, proposed as fresh
    assert one_vote(actions, PREVOTE).value_id == vid(V1)


# -- prevote on a re-proposal with a proof-of-lock round [L28-33] -------------------------


def test_L28_30_prevote_for_a_reproposal_backed_by_a_quorum_of_prevotes():
    bench = Bench()
    core = bench.started(2)
    # round 0: prevotes for V1 from 0, 1, 3 are seen, but never the proposal, so nothing is locked
    bench.feed(core, *(bench.prevote(i, 0, V1) for i in (0, 1, 3)))
    assert core.locked_round == -1
    enter_round(bench, core, 1, via=(0, 3))
    actions = core.on_proposal(bench.proposal(1, V1, valid_round=0))
    assert one_vote(actions, PREVOTE).value_id == vid(V1)


def test_L28_reproposal_waits_for_the_prevotes_of_its_valid_round():
    bench = Bench()
    core = bench.started(2)
    enter_round(bench, core, 1, via=(0, 3))
    assert sent(core.on_proposal(bench.proposal(1, V1, valid_round=0))) == []
    assert core.step == PROPOSE
    assert sent(bench.feed(core, bench.prevote(0, 0, V1), bench.prevote(1, 0, V1))) == []
    # prevotes for another value, or precommits, do not complete the proof
    assert sent(bench.feed(core, bench.prevote(3, 0, V2), bench.precommit(3, 0, V1))) == []
    core2 = bench.started(2)
    enter_round(bench, core2, 1, via=(0, 3))
    bench.feed(core2, bench.proposal(1, V1, valid_round=0), bench.prevote(0, 0, V1), bench.prevote(1, 0, V1))
    actions = core2.on_vote(bench.prevote(3, 0, V1))  # the third prevote completes the quorum
    assert one_vote(actions, PREVOTE).value_id == vid(V1)


def test_L28_without_the_proof_the_propose_timeout_gives_a_nil_prevote():
    bench = Bench()
    core = bench.started(2)
    enter_round(bench, core, 1, via=(0, 3))
    core.on_proposal(bench.proposal(1, V1, valid_round=0))
    actions = core.on_timeout(propose_timeout(1))
    assert one_vote(actions, PREVOTE).value_id is None
    # the proof arriving afterwards is too late for this round
    late = bench.feed(core, *(bench.prevote(i, 0, V1) for i in (0, 1, 3)))
    assert sent(late, Vote, PREVOTE) == []


def test_L29_lock_from_a_later_round_refuses_an_older_proof():
    bench = Bench()
    core = bench.started(3)
    # prevotes for V2 in round 0 (no proposal seen: no lock), then a lock on V1 in round 1
    bench.feed(core, *(bench.prevote(i, 0, V2) for i in (0, 1, 2)))
    enter_round(bench, core, 1, via=(0, 2))
    lock(bench, core, 1, V1, voters=(0, 1, 2))
    enter_round(bench, core, 2, via=(0, 1))
    actions = core.on_proposal(bench.proposal(2, V2, valid_round=0))
    assert one_vote(actions, PREVOTE).value_id is None  # lockedRound 1 > validRound 0, and not V1


def test_L29_lock_from_an_earlier_or_equal_round_yields_to_a_newer_proof():
    bench = Bench()
    core = bench.started(3)
    lock(bench, core, 0, V1, voters=(0, 1, 2))
    enter_round(bench, core, 1, via=(0, 2))
    bench.feed(core, *(bench.prevote(i, 1, V2) for i in (0, 1, 2)))  # a quorum for V2 in round 1
    assert core.locked_value == V1  # no proposal for V2 in round 1 was seen: still locked on V1
    enter_round(bench, core, 2, via=(0, 1))
    actions = core.on_proposal(bench.proposal(2, V2, valid_round=1))
    assert one_vote(actions, PREVOTE).value_id == vid(V2)  # lockedRound 0 <= validRound 1
    # and with validRound equal to lockedRound (only possible for the locked value's own round)
    core2 = bench.started(3)
    lock(bench, core2, 0, V1, voters=(0, 1, 2))
    enter_round(bench, core2, 1, via=(0, 2))
    actions = core2.on_proposal(bench.proposal(1, V1, valid_round=0))
    assert one_vote(actions, PREVOTE).value_id == vid(V1)


def test_L29_locked_value_is_prevoted_even_with_an_older_proof():
    bench = Bench()
    core = bench.started(3)
    bench.feed(core, *(bench.prevote(i, 0, V1) for i in (0, 1, 2)))
    enter_round(bench, core, 1, via=(0, 2))
    lock(bench, core, 1, V1, voters=(0, 1, 2))
    enter_round(bench, core, 2, via=(0, 1))
    actions = core.on_proposal(bench.proposal(2, V1, valid_round=0))
    assert one_vote(actions, PREVOTE).value_id == vid(V1)  # lockedValue = v


def test_L32_reproposal_of_an_invalid_value_gets_nil():
    bench = Bench()
    core = bench.started(2)
    bench.feed(core, *(bench.prevote(i, 0, BAD) for i in (0, 1, 3)))
    enter_round(bench, core, 1, via=(0, 3))
    actions = core.on_proposal(bench.proposal(1, BAD, valid_round=0))
    assert one_vote(actions, PREVOTE).value_id is None


def test_proposal_with_an_impossible_valid_round_is_dropped():
    bench = Bench()
    core = bench.started(2)
    enter_round(bench, core, 1, via=(0, 3))
    key = bench.keys[1]
    for valid_round in (1, 2, -2):  # not earlier than the round, or below -1
        forged = Proposal(HEIGHT, 1, V1, valid_round, key.public_key, key.sign("consensus/proposal", b"x"))
        assert core.on_proposal(forged) == []
    assert core.step == PROPOSE and not [m for m in core.messages() if isinstance(m, Proposal)]


# -- quorum of any prevotes [L34-35] ----------------------------------------------------


def test_L34_prevote_timeout_is_scheduled_once_on_a_quorum_of_any_prevotes():
    bench = Bench()
    core = bench.started(1)
    core.on_proposal(bench.proposal(0, V1))  # own prevote for V1
    assert timers(core.on_vote(bench.prevote(0, 0, V1))) == []  # 2 of 4
    actions = core.on_vote(bench.prevote(2, 0, None))  # 3 of 4, mixed values
    assert timers(actions) == [(prevote_timeout(0), 200)]
    assert timers(core.on_vote(bench.prevote(3, 0, V2))) == []  # only "for the first time"


def test_L34_not_before_the_prevote_step():
    bench = Bench()
    core = bench.started(1)
    actions = bench.feed(core, bench.prevote(0, 0, V1), bench.prevote(2, 0, None), bench.prevote(3, 0, V2))
    assert timers(actions) == [] and core.step == PROPOSE
    # once the core prevotes (here: propose timeout), the rule applies
    actions = core.on_timeout(propose_timeout(0))
    assert one_vote(actions, PREVOTE).value_id is None
    assert timers(actions) == [(prevote_timeout(0), 200)]


# -- quorum of prevotes for the proposal [L36-43] -----------------------------------------


def test_L36_41_lock_and_precommit_on_a_quorum_of_prevotes():
    bench = Bench()
    core = bench.started(1)
    core.on_proposal(bench.proposal(0, V1))
    assert sent(core.on_vote(bench.prevote(0, 0, V1))) == []  # own + 1 = 2 of 4
    actions = core.on_vote(bench.prevote(2, 0, V1))
    precommit = one_vote(actions, PRECOMMIT)
    assert (precommit.round, precommit.value_id) == (0, vid(V1))
    assert (core.locked_round, core.locked_value) == (0, V1)
    assert (core.valid_round, core.valid_value) == (0, V1)
    assert core.step == PRECOMMIT
    assert sent(core.on_vote(bench.prevote(3, 0, V1))) == []  # "for the first time"


def test_L36_needs_the_proposal_itself():
    bench = Bench()
    core = bench.started(1)
    core.on_timeout(propose_timeout(0))  # prevote nil, step prevote
    actions = bench.feed(core, *(bench.prevote(i, 0, V1) for i in (0, 2, 3)))
    assert sent(actions, Vote, PRECOMMIT) == [] and core.locked_round == -1
    actions = core.on_proposal(bench.proposal(0, V1))  # the proposal arrives last
    assert one_vote(actions, PRECOMMIT).value_id == vid(V1)
    assert core.locked_value == V1  # although this node itself prevoted nil


def test_L36_not_before_the_prevote_step():
    """A quorum of prevotes for a re-proposed value arrives while this node still waits, in
    the propose step, for the proof from the value's valid round.  The rule must not be
    spent then: once the node prevotes, it has to lock and precommit."""
    bench = Bench()
    core = bench.started(1)
    core.on_timeout(propose_timeout(0))
    enter_round(bench, core, 2, via=(2, 3))
    assert sent(core.on_proposal(bench.proposal(2, V1, valid_round=0))) == []  # no proof yet
    actions = bench.feed(core, *(bench.prevote(i, 2, V1) for i in (0, 2, 3)))
    assert sent(actions) == [] and core.step == PROPOSE
    assert (core.valid_round, core.locked_round) == (-1, -1)
    actions = bench.feed(core, *(bench.prevote(i, 0, V1) for i in (0, 2, 3)))  # the proof arrives
    assert one_vote(actions, PREVOTE).value_id == vid(V1)
    assert one_vote(actions, PRECOMMIT).value_id == vid(V1)
    assert (core.valid_round, core.locked_round) == (2, 2)


def test_L36_does_not_lock_an_invalid_value_even_with_a_quorum():
    bench = Bench()
    core = bench.started(1)
    core.on_proposal(bench.proposal(0, BAD))  # prevotes nil
    actions = bench.feed(core, *(bench.prevote(i, 0, BAD) for i in (0, 2, 3)))
    assert sent(actions, Vote, PRECOMMIT) == []
    assert core.locked_round == -1 and core.valid_round == -1


def test_L36_prevotes_from_another_round_do_not_count():
    bench = Bench()
    core = bench.started(1)
    core.on_proposal(bench.proposal(0, V1))
    actions = bench.feed(core, bench.prevote(0, 1, V1), bench.prevote(2, 0, V1 + b"x"), bench.precommit(3, 0, V1))
    assert sent(actions, Vote, PRECOMMIT) == [] and core.locked_round == -1


def test_L42_43_after_precommitting_only_the_valid_value_is_updated():
    bench = Bench(n=7)  # quorum 5
    core = bench.started(1)
    core.on_proposal(bench.proposal(0, V1))  # own prevote for V1
    bench.feed(core, *(bench.prevote(i, 0, None) for i in (0, 2)), *(bench.prevote(i, 0, V1) for i in (3, 4)))
    actions = core.on_timeout(prevote_timeout(0))  # 5 prevotes, no quorum for a value: precommit nil
    assert one_vote(actions, PRECOMMIT).value_id is None and core.step == PRECOMMIT
    actions = bench.feed(core, bench.prevote(5, 0, V1), bench.prevote(6, 0, V1))  # now V1 has 5
    assert sent(actions, Vote) == []  # no second precommit
    assert (core.valid_round, core.valid_value) == (0, V1)
    assert core.locked_round == -1  # not locked: it had already left the prevote step


# -- quorum of nil prevotes [L44-46] ----------------------------------------------------


def test_L44_46_precommit_nil_on_a_quorum_of_nil_prevotes():
    bench = Bench()
    core = bench.started(1)
    core.on_proposal(bench.proposal(0, V1))
    assert sent(core.on_vote(bench.prevote(0, 0, None))) == []
    assert sent(core.on_vote(bench.prevote(2, 0, None)), Vote) == []  # 2 nil + own V1: no nil quorum
    actions = core.on_vote(bench.prevote(3, 0, None))
    assert one_vote(actions, PRECOMMIT).value_id is None
    assert core.step == PRECOMMIT and core.locked_round == -1


def test_L44_only_in_the_prevote_step():
    bench = Bench()
    core = bench.started(1)
    actions = bench.feed(core, *(bench.prevote(i, 0, None) for i in (0, 2, 3)))
    assert sent(actions) == [] and core.step == PROPOSE


# -- quorum of any precommits [L47-48] ----------------------------------------------------


def test_L47_precommit_timeout_is_scheduled_once_in_any_step():
    bench = Bench()
    core = bench.started(1)
    assert timers(bench.feed(core, bench.precommit(0, 0, V1), bench.precommit(2, 0, None))) == []
    actions = core.on_vote(bench.precommit(3, 0, V2))
    assert timers(actions) == [(precommit_timeout(0), 100)] and core.step == PROPOSE
    assert timers(core.on_vote(bench.precommit(1, 0, None))) == []


def test_L47_only_for_the_current_round_and_applied_on_entering_it():
    bench = Bench()
    core = bench.started(1)
    actions = bench.feed(core, *(bench.precommit(i, 1, None) for i in (0, 2)))  # also skips to round 1
    assert core.round == 1 and (precommit_timeout(1), 150) not in timers(actions)
    core2 = bench.started(1)
    # precommits of a future round are kept, and count once that round is the current one
    actions = bench.feed(core2, bench.precommit(0, 2, None))
    assert timers(actions) == [] and core2.round == 0
    actions = bench.feed(core2, bench.precommit(2, 2, None), bench.precommit(3, 2, None))
    assert core2.round == 2 and (precommit_timeout(2), 200) in timers(actions)
    # a round entered with the quorum already there gets its timer on entry
    core3 = bench.core(1)
    bench.feed(core3, *(bench.precommit(i, 0, None) for i in (0, 2, 3)))
    assert (precommit_timeout(0), 100) in timers(core3.start())


# -- decision [L49-54] ------------------------------------------------------------------


def test_L49_decide_on_a_proposal_and_a_quorum_of_precommits():
    bench = Bench()
    core = bench.started(1)
    core.on_proposal(bench.proposal(0, V1))
    assert decisions(bench.feed(core, bench.precommit(0, 0, V1), bench.precommit(2, 0, V1))) == []
    assert core.decided is None
    actions = core.on_vote(bench.precommit(3, 0, V1))
    (decision,) = decisions(actions)
    assert core.decided == decision
    assert (decision.height, decision.round, decision.value) == (HEIGHT, 0, V1)
    assert decision.commit.block_hash == vid(V1) and decision.commit.round == 0
    assert verify_commit(decision.commit, bench.validators, CHAIN)
    signers = [s.validator for s in decision.commit.signatures]
    assert signers == sorted(bench.pk(i) for i in (0, 2, 3))  # this node itself never precommitted
    # the height is over: nothing more is emitted
    assert core.on_vote(bench.precommit(1, 0, V1)) == []
    assert core.on_proposal(bench.proposal(0, V2)) == []
    assert core.on_timeout(propose_timeout(0)) == []


def test_L49_the_commit_includes_this_validators_own_precommit():
    bench = Bench()
    core = bench.started(1)
    actions = lock(bench, core, 0, V1, voters=(0, 2))  # own prevote completes the quorum
    assert one_vote(actions, PRECOMMIT).value_id == vid(V1)
    actions = bench.feed(core, bench.precommit(0, 0, V1), bench.precommit(3, 0, V1))
    (decision,) = decisions(actions)
    assert [s.validator for s in decision.commit.signatures] == sorted(bench.pk(i) for i in (0, 1, 3))
    assert verify_commit(decision.commit, bench.validators, CHAIN)


def test_L49_precommits_first_then_the_proposal():
    bench = Bench()
    core = bench.started(1)
    actions = bench.feed(core, *(bench.precommit(i, 0, V1) for i in (0, 2, 3)))
    assert decisions(actions) == [] and core.decided is None
    (decision,) = decisions(core.on_proposal(bench.proposal(0, V1)))
    assert decision.value == V1


def test_L49_decides_in_an_earlier_round_than_the_current_one():
    bench = Bench()
    core = bench.started(1)
    core.on_proposal(bench.proposal(0, V1))
    enter_round(bench, core, 3, via=(0, 2))
    actions = bench.feed(core, *(bench.precommit(i, 0, V1) for i in (0, 2, 3)))
    (decision,) = decisions(actions)
    assert (decision.round, decision.value) == (0, V1) and core.round == 3


def test_L49_late_joiner_decides_in_a_later_round_than_its_own():
    bench = Bench()
    core = bench.started(1)
    # a node that just started (round 0) receives round 2's proposal and precommits
    actions = bench.feed(
        core, bench.proposal(2, V2), bench.precommit(0, 2, V2), bench.precommit(2, 2, V2), bench.precommit(3, 2, V2)
    )
    (decision,) = decisions(actions)
    assert (decision.round, decision.value) == (2, V2)
    assert verify_commit(decision.commit, bench.validators, CHAIN)


def test_L49_quorum_must_be_for_one_value_in_one_round():
    bench = Bench()
    core = bench.started(1)
    bench.feed(core, bench.proposal(0, V1), bench.proposal(1, V1, valid_round=-1))
    split = bench.feed(
        core,
        bench.precommit(0, 0, V1), bench.precommit(2, 0, V1),  # two in round 0
        bench.precommit(3, 1, V1), bench.precommit(0, 1, V1),  # two in round 1
        bench.precommit(3, 0, V2),  # a different value
        bench.precommit(3, 0, None),
        bench.prevote(3, 0, V1), bench.prevote(1, 0, V1),  # prevotes are not precommits
    )
    assert decisions(split) == [] and core.decided is None


def test_L50_never_decides_an_invalid_value():
    bench = Bench()
    core = bench.started(1)
    actions = bench.feed(core, bench.proposal(0, BAD), *(bench.precommit(i, 0, BAD) for i in (0, 2, 3)))
    assert decisions(actions) == [] and core.decided is None
    assert (HEIGHT, 0, BAD) in bench.apps[1].validated


def test_L50_the_decided_value_was_validated():
    bench = Bench()
    observer = bench.started(None)
    bench.feed(observer, bench.proposal(0, V1), *(bench.precommit(i, 0, V1) for i in (0, 2, 3)))
    assert observer.decided is not None and bench.apps[None].validated == [(HEIGHT, 0, V1)]


def test_L49_needs_the_value_for_the_quorum_id_not_another_proposal():
    bench = Bench()
    core = bench.started(1)
    actions = bench.feed(core, bench.proposal(0, V2), *(bench.precommit(i, 0, V1) for i in (0, 2, 3)))
    assert decisions(actions) == []
    (decision,) = decisions(core.on_proposal(bench.proposal(0, V1)))  # the equivocating proposer's other value
    assert decision.value == V1


# -- round skipping [L55-56] ------------------------------------------------------------


def test_L55_skip_to_a_round_in_which_more_than_f_validators_are():
    bench = Bench()
    core = bench.started(1)
    assert core.on_vote(bench.prevote(0, 3, None)) == []  # one validator (f = 1) is not enough
    assert core.round == 0
    actions = core.on_vote(bench.precommit(2, 3, V1))  # any message type counts
    assert core.round == 3 and core.step == PROPOSE
    assert timers(actions) == [(propose_timeout(3), 450)]


def test_L55_the_same_validator_twice_is_still_one_validator():
    bench = Bench()
    core = bench.started(1)
    bench.feed(core, bench.prevote(0, 3, None), bench.precommit(0, 3, None), bench.prevote(0, 4, V1))
    assert core.round == 0


def test_L55_a_proposal_counts_as_a_message_from_its_round():
    bench = Bench()
    core = bench.started(1)
    bench.feed(core, bench.proposal(2, V1))  # from validator 2
    assert core.round == 0
    actions = core.on_vote(bench.prevote(3, 2, None))
    assert core.round == 2
    assert one_vote(actions, PREVOTE).value_id == vid(V1)  # the stored proposal is applied at once


def test_L55_skips_to_the_highest_round_reached_by_more_than_f():
    bench = Bench()
    core = bench.started(1)
    bench.feed(core, bench.prevote(0, 9, None))  # one validator claims round 9
    bench.feed(core, bench.prevote(2, 5, None))
    assert core.round == 5  # two validators are at round 5 or later
    bench.feed(core, bench.prevote(3, 7, None))
    assert core.round == 7  # two validators are at round 7 or later
    bench.feed(core, bench.prevote(2, 6, None))  # nothing new: validator 2 is not beyond 7
    assert core.round == 7


def test_L55_never_moves_backwards_and_own_round_messages_do_not_skip():
    bench = Bench()
    core = bench.started(1)
    enter_round(bench, core, 4, via=(0, 2))
    bench.feed(core, bench.prevote(0, 2, None), bench.prevote(2, 2, None), bench.prevote(3, 2, None))
    assert core.round == 4
    bench.feed(core, bench.prevote(3, 4, None))
    assert core.round == 4


# -- timeouts [L57-67] --------------------------------------------------------------------


def test_L57_60_propose_timeout_prevotes_nil():
    bench = Bench()
    core = bench.started(1)
    actions = core.on_timeout(propose_timeout(0))
    assert one_vote(actions, PREVOTE).value_id is None and core.step == PREVOTE
    assert core.on_timeout(propose_timeout(0)) == []  # delivered once
    # a proposal that arrives after the timeout gets no second prevote
    assert sent(core.on_proposal(bench.proposal(0, V1)), Vote, PREVOTE) == []


def test_L58_propose_timeout_after_prevoting_does_nothing():
    bench = Bench()
    core = bench.started(1)
    core.on_proposal(bench.proposal(0, V1))
    assert core.on_timeout(propose_timeout(0)) == [] and core.step == PREVOTE


def test_L58_propose_timeout_in_the_precommit_step_does_not_move_the_step_back():
    bench = Bench()
    core = bench.started(1)
    lock(bench, core, 0, V1, voters=(0, 2))
    assert core.step == PRECOMMIT
    assert core.on_timeout(propose_timeout(0)) == [] and core.step == PRECOMMIT


def test_L61_64_prevote_timeout_precommits_nil():
    bench = Bench()
    core = bench.started(1)
    core.on_proposal(bench.proposal(0, V1))
    bench.feed(core, bench.prevote(0, 0, V1), bench.prevote(2, 0, V2))  # quorum of any, none for a value
    actions = core.on_timeout(prevote_timeout(0))
    assert one_vote(actions, PRECOMMIT).value_id is None and core.step == PRECOMMIT
    assert core.locked_round == -1


def test_L62_prevote_timeout_after_precommitting_does_nothing():
    bench = Bench()
    core = bench.started(1)
    core.on_proposal(bench.proposal(0, V1))
    bench.feed(core, bench.prevote(0, 0, None), bench.prevote(2, 0, V1))  # schedules the timer
    bench.feed(core, bench.prevote(3, 0, V1))  # quorum for V1: precommit V1
    assert core.step == PRECOMMIT
    assert core.on_timeout(prevote_timeout(0)) == []
    assert core.locked_value == V1


def test_L62_prevote_timeout_in_the_precommit_step_signs_nothing_even_if_no_precommit_went_out():
    class RefuseOnce(SignGuard):
        def __init__(self):
            super().__init__(None)
            self.refused = False

        def authorize(self, height, round_, step, digest):
            if step == PRECOMMIT and not self.refused:
                self.refused = True
                return False
            return super().authorize(height, round_, step, digest)

    bench = Bench()
    guard = RefuseOnce()
    core = bench.started(1, sign_guard=guard)
    core.on_proposal(bench.proposal(0, V1))
    bench.feed(core, bench.prevote(0, 0, None), bench.prevote(2, 0, V1))  # schedules the timer
    actions = bench.feed(core, bench.prevote(3, 0, V1))  # quorum for V1: lock, but the precommit is refused
    assert sent(actions) == [] and guard.refused and core.step == PRECOMMIT and core.locked_value == V1
    # the step is precommit, so the timeout must not produce a nil precommit now
    assert core.on_timeout(prevote_timeout(0)) == []


def test_L65_67_precommit_timeout_starts_the_next_round():
    bench = Bench()
    core = bench.started(1)
    bench.feed(core, *(bench.precommit(i, 0, None) for i in (0, 2, 3)))
    actions = core.on_timeout(precommit_timeout(0))
    assert core.round == 1 and core.step == PREVOTE  # validator 1 proposes round 1 and prevotes
    (proposal,) = sent(actions, Proposal)
    assert (proposal.round, proposal.valid_round) == (1, -1)
    assert one_vote(actions, PREVOTE).value_id == vid(proposal.value)


def test_L66_stale_or_foreign_timeouts_are_ignored():
    bench = Bench()
    core = bench.started(1)
    bench.feed(core, *(bench.precommit(i, 0, None) for i in (0, 2, 3)))  # schedules precommit timeout 0
    enter_round(bench, core, 2, via=(0, 3))
    assert core.on_timeout(precommit_timeout(0)) == [] and core.round == 2  # an earlier round
    assert core.on_timeout(propose_timeout(0)) == []
    assert core.on_timeout(Timeout(HEIGHT + 1, 2, PROPOSE)) == []  # another height
    assert core.on_timeout(Timeout(HEIGHT - 1, 2, PROPOSE)) == []
    assert core.on_timeout("timeout") == []  # type: ignore[arg-type]
    assert core.round == 2 and core.step == PROPOSE


def test_timeouts_that_were_never_scheduled_are_ignored():
    bench = Bench()
    core = bench.started(1)
    assert core.on_timeout(prevote_timeout(0)) == []  # no quorum of prevotes was seen
    assert core.on_timeout(precommit_timeout(0)) == []  # a rogue timer must not advance the round
    assert core.on_timeout(Timeout(HEIGHT, 0, "commit")) == []
    assert (core.round, core.step) == (0, PROPOSE)
    unstarted = bench.core(1)
    assert unstarted.on_timeout(propose_timeout(0)) == []


# -- the proposer re-proposes its valid value [L15-16, L19] ---------------------------------


def test_L15_16_proposer_reproposes_its_valid_value_with_its_valid_round():
    bench = Bench()
    core = bench.started(1)  # proposer of round 1
    lock(bench, core, 0, V1, voters=(0, 2))
    bench.feed(core, bench.precommit(0, 0, None), bench.precommit(2, 0, None))  # with own: quorum of any
    actions = core.on_timeout(precommit_timeout(0))
    (proposal,) = sent(actions, Proposal)
    assert (proposal.round, proposal.value, proposal.valid_round) == (1, V1, 0)
    assert bench.apps[1].made == 0  # no new value was built
    assert one_vote(actions, PREVOTE).value_id == vid(V1)  # [L28-30] on its own proposal


def test_valid_value_without_lock_is_also_reproposed():
    bench = Bench()
    core = bench.started(1)
    core.on_proposal(bench.proposal(0, V1))
    bench.feed(core, bench.prevote(0, 0, None), bench.prevote(2, 0, None))
    core.on_timeout(prevote_timeout(0))  # precommit nil; not locked
    bench.feed(core, bench.prevote(3, 0, V1), bench.prevote(2, 0, V1), bench.prevote(0, 0, V1))
    assert core.locked_round == -1 and core.valid_value == V1
    bench.feed(core, bench.precommit(0, 0, None), bench.precommit(2, 0, None))
    actions = core.on_timeout(precommit_timeout(0))
    (proposal,) = sent(actions, Proposal)
    assert (proposal.value, proposal.valid_round) == (V1, 0)


# -- messages are verified before they change anything ---------------------------------------


def _forged_vote(bench, i, vote_type, round_, value, signer):
    real = sign_vote(bench.keys[signer], CHAIN, vote_type, HEIGHT, round_, vid(value))
    return Vote(vote_type, HEIGHT, round_, vid(value), bench.pk(i), real.signature)


def test_votes_with_bad_signatures_change_nothing():
    bench = Bench()
    core = bench.started(1)
    core.on_proposal(bench.proposal(0, V1))
    before = core.messages()
    bad_votes = [
        _forged_vote(bench, 0, PREVOTE, 0, V1, signer=2),  # signed by someone else
        _forged_vote(bench, 2, PRECOMMIT, 0, V1, signer=3),
        bench.prevote(0, 0, V1, chain="other-chain"),  # signed for another chain
        Vote(PREVOTE, HEIGHT, 0, vid(V1), bench.pk(0), bench.precommit(0, 0, V1).signature),  # a precommit signature
        Vote(PREVOTE, HEIGHT, 0, vid(V1), bench.pk(0), bench.prevote(0, 1, V1).signature),  # another round's
        Vote(PREVOTE, HEIGHT, 0, vid(V1), bench.pk(0), bench.prevote(0, 0, V2).signature),  # another value's
        Vote(PREVOTE, HEIGHT, 0, vid(V1), bench.pk(0), b"\x00" * 64),
    ]
    for vote in bad_votes:
        assert core.on_vote(vote) == []
    # three forged prevotes and precommits "from" 0, 2, 3 would otherwise be a quorum
    for i in (0, 2, 3):
        assert core.on_vote(_forged_vote(bench, i, PREVOTE, 0, V1, signer=1)) == []
        assert core.on_vote(_forged_vote(bench, i, PRECOMMIT, 0, V1, signer=1)) == []
        assert core.on_vote(_forged_vote(bench, i, PREVOTE, 5, V1, signer=1)) == []  # nor a round skip
        assert core.on_vote(_forged_vote(bench, i, PREVOTE, 500, V1, signer=1)) == []
    assert core.messages() == before and core.decided is None
    assert (core.round, core.step, core.locked_round) == (0, PREVOTE, -1)
    assert core.evidence == ()


def test_votes_from_non_validators_change_nothing():
    bench = Bench()
    core = bench.started(1)
    core.on_proposal(bench.proposal(0, V1))
    before = core.messages()
    outsiders = [SigningKey(bytes([50 + i]) * 32) for i in range(4)]
    for key in outsiders:  # validly signed, but not by validators
        for vote_type in (PREVOTE, PRECOMMIT):
            assert core.on_vote(sign_vote(key, CHAIN, vote_type, HEIGHT, 0, vid(V1))) == []
        assert core.on_vote(sign_vote(key, CHAIN, PREVOTE, HEIGHT, 6, None)) == []
        assert core.on_vote(sign_vote(key, CHAIN, PREVOTE, HEIGHT, 600, None)) == []
    assert core.messages() == before and core.decided is None and core.round == 0


def test_messages_for_other_heights_are_ignored():
    bench = Bench()
    core = bench.started(1)
    for height in (HEIGHT - 1, HEIGHT + 1):
        assert core.on_proposal(bench.proposal(0, V1, height=height)) == []
        for i in (0, 2, 3):
            assert core.on_vote(bench.prevote(i, 0, V1, height=height)) == []
            assert core.on_vote(bench.precommit(i, 0, V1, height=height)) == []
            assert core.on_vote(bench.prevote(i, 4, None, height=height)) == []
    # votes signed for this height but relabelled do not verify either
    relabelled = bench.prevote(0, 0, V1, height=HEIGHT + 1)
    assert core.on_vote(Vote(PREVOTE, HEIGHT, 0, vid(V1), bench.pk(0), relabelled.signature)) == []
    assert core.messages() == () and (core.round, core.step) == (0, PROPOSE)


def test_proposals_with_bad_signatures_change_nothing():
    bench = Bench()
    core = bench.started(2)
    good = bench.proposal(0, V1)
    forged = [
        Proposal(HEIGHT, 0, V2, -1, good.proposer, good.signature),  # another value under V1's signature
        Proposal(HEIGHT, 0, V1, -1, good.proposer, b"\x00" * 64),
        Proposal(HEIGHT, 0, V1, -1, good.proposer, bench.proposal(0, V1, chain="other-chain").signature),
        Proposal(HEIGHT, 0, V1, -1, good.proposer, bench.proposal(0, V1, signer=1).signature),
        Proposal(HEIGHT, 0, V1, -1, good.proposer, bench.prevote(0, 0, V1).signature),  # a vote signature
    ]
    for proposal in forged:
        assert core.on_proposal(proposal) == []
    # the proof-of-lock round is signed too
    enter_round(bench, core, 1, via=(0, 3))
    with_valid_round = bench.proposal(1, V1, valid_round=0)
    assert core.on_proposal(Proposal(HEIGHT, 1, V1, -1, with_valid_round.proposer, with_valid_round.signature)) == []
    assert not [m for m in core.messages() if isinstance(m, Proposal)]


def test_malformed_and_oversized_values_are_dropped():
    bench = Bench()
    core = bench.started(1, max_value_bytes=64)
    assert core.on_proposal(bench.proposal(0, JUNK)) == []  # the app cannot even name it
    big = b"ok:" + b"x" * 62
    assert core.on_proposal(bench.proposal(0, big)) == []  # 65 bytes > 64
    assert core.messages() == () and core.step == PROPOSE
    fits = b"ok:" + b"x" * 61
    assert one_vote(core.on_proposal(bench.proposal(0, fits)), PREVOTE).value_id == vid(fits)


@pytest.mark.parametrize("bad_id", [b"short", b"x" * 33, None, "t" * 32, [1], bytearray(32), 7])
def test_an_app_returning_a_bad_id_cannot_poison_the_core(bad_id):
    class BadId(App):
        def value_id(self, value):
            return bad_id

    bench = Bench()
    core = bench.started(1, app=BadId())
    assert core.on_proposal(bench.proposal(0, V1)) == [] and core.messages() == ()
    assert core.step == PROPOSE


def test_structurally_invalid_proposals_are_ignored_without_raising():
    bench = Bench()
    core = bench.started(1)
    good = bench.proposal(0, V1)
    fields = dict(height=HEIGHT, round=0, value=V1, valid_round=-1, proposer=good.proposer, signature=good.signature)
    for change in (
        dict(round="0"), dict(round=None), dict(round=True), dict(round=-1), dict(round=2**40), dict(round=0.0),
        dict(value="text"), dict(value=None), dict(value=[1]), dict(valid_round=0), dict(valid_round=-2),
        dict(valid_round=None), dict(valid_round="x"), dict(proposer=None), dict(proposer=[1]),
        dict(proposer=b"short"), dict(signature=None), dict(signature=b"short"), dict(height=True),
        dict(height=float(HEIGHT)), dict(height=None), dict(height=-1),
    ):
        assert core.on_proposal(Proposal(**{**fields, **change})) == [], change  # type: ignore[arg-type]
    assert core.messages() == () and core.step == PROPOSE
    assert one_vote(core.on_proposal(good), PREVOTE).value_id == vid(V1)


def test_proposals_after_the_decision_are_ignored():
    bench = Bench()
    core = bench.started(1)
    bench.feed(core, bench.proposal(0, V1), *(bench.precommit(i, 0, V1) for i in (0, 2, 3)))
    assert core.decided is not None
    held = core.messages()
    assert core.on_proposal(bench.proposal(0, V2)) == [] and core.on_proposal(bench.proposal(2, V2)) == []
    assert core.messages() == held and core.decided.value == V1


@pytest.mark.parametrize("junk", [None, 5, "vote", b"bytes", {"type": "prevote"}, object()])
def test_junk_objects_are_ignored(junk):
    bench = Bench()
    core = bench.started(1)
    assert core.on_vote(junk) == [] and core.on_proposal(junk) == [] and core.on_timeout(junk) == []
    assert core.on_vote(bench.proposal(0, V1)) == [] and core.on_proposal(bench.prevote(0, 0, V1)) == []
    assert core.messages() == ()


def test_structurally_invalid_votes_are_ignored_without_raising():
    bench = Bench()
    core = bench.started(1)
    good = bench.prevote(0, 0, V1)
    fields = dict(type=PREVOTE, height=HEIGHT, round=0, value_id=vid(V1), validator=good.validator, signature=good.signature)
    for change in (
        dict(type="commit"), dict(round=-1), dict(round=True), dict(round=2**40), dict(value_id=b"short"),
        dict(value_id="text"), dict(validator=b"short"), dict(signature=b"short"), dict(height=True),
        dict(round="0"), dict(round=None), dict(round=0.0), dict(type=None), dict(type=[PREVOTE]),
        dict(value_id=[1]), dict(validator=None), dict(validator=[1]), dict(signature=None),
        dict(height=float(HEIGHT)), dict(height=None),
    ):
        assert core.on_vote(Vote(**{**fields, **change})) == [], change  # type: ignore[arg-type]
    assert core.messages() == ()
    assert core.on_vote(good) == [] and core.messages() == (good,)  # the well-formed one is counted


def test_duplicate_messages_have_no_further_effect():
    bench = Bench()
    core = bench.started(1)
    proposal = bench.proposal(0, V1)
    assert sent(core.on_proposal(proposal))
    assert core.on_proposal(proposal) == []
    vote = bench.prevote(0, 0, V1)
    core.on_vote(vote)
    assert core.on_vote(vote) == []  # counted once: own + validator 0 = 2 of 4
    assert core.on_vote(bench.prevote(0, 0, V1)) == []
    assert core.step == PREVOTE and core.locked_round == -1
    own = [m for m in core.messages() if isinstance(m, Vote) and m.validator == bench.pk(1)]
    assert core.on_vote(own[0]) == []  # its own broadcast echoed back


def test_messages_before_start_are_kept_and_applied_at_start():
    bench = Bench()
    core = bench.core(1)
    early = bench.feed(core, bench.proposal(0, V1), bench.prevote(0, 0, V1), bench.prevote(2, 0, V1))
    assert early == [] and core.round == -1
    actions = core.start()
    assert one_vote(actions, PREVOTE).value_id == vid(V1)
    assert one_vote(actions, PRECOMMIT).value_id == vid(V1)  # own prevote completed the quorum


# -- voting power ------------------------------------------------------------------------


def test_quorums_count_power_not_heads():
    # powers 4,1,1,1: total 7, quorum 5, fault bound 2
    bench = Bench(powers=[4, 1, 1, 1])
    assert (bench.validators.quorum_power, bench.validators.max_faulty_power) == (5, 2)
    core = bench.started(1)
    core.on_proposal(bench.proposal(0, V1))  # own prevote: power 1
    # three of four validators, but only power 3: no quorum
    actions = bench.feed(core, bench.prevote(2, 0, V1), bench.prevote(3, 0, V1))
    assert sent(actions) == [] and timers(actions) == [] and core.locked_round == -1
    # the heavy validator alone completes it
    actions = core.on_vote(bench.prevote(0, 0, V1))
    assert one_vote(actions, PRECOMMIT).value_id == vid(V1)
    # precommits: 2 heads with power 5 decide; 3 heads with power 3 do not
    light = bench.started(2)
    light.on_proposal(bench.proposal(0, V1))
    assert decisions(bench.feed(light, bench.precommit(1, 0, V1), bench.precommit(3, 0, V1))) == []
    observer = bench.started(None)
    observer.on_proposal(bench.proposal(0, V1))
    assert decisions(bench.feed(observer, *(bench.precommit(i, 0, V1) for i in (1, 2, 3)))) == []
    (decision,) = decisions(bench.feed(observer, bench.precommit(0, 0, V1)))
    assert verify_commit(decision.commit, bench.validators, CHAIN)
    two_heads = bench.started(None)
    two_heads.on_proposal(bench.proposal(0, V1))
    (decision,) = decisions(bench.feed(two_heads, bench.precommit(0, 0, V1), bench.precommit(1, 0, V1)))
    assert len(decision.commit.signatures) == 2 and verify_commit(decision.commit, bench.validators, CHAIN)


def test_round_skip_counts_power_not_heads():
    bench = Bench(powers=[4, 1, 1, 1])  # fault bound 2
    core = bench.started(1)
    bench.feed(core, bench.prevote(2, 3, None), bench.prevote(3, 3, None))  # two heads, power 2
    assert core.round == 0
    core.on_vote(bench.prevote(0, 2, None))  # power 4 > 2, on its own
    assert core.round == 2
    other = bench.started(0)
    bench.feed(other, bench.prevote(1, 3, None), bench.prevote(2, 3, None), bench.prevote(3, 3, None))
    assert other.round == 3  # three light validators: power 3 > 2


@pytest.mark.parametrize("n", [1, 2, 3])
def test_small_validator_sets(n):
    bench = Bench(n=n)
    cores = [bench.core(i) for i in range(n)]
    inbox = []
    for core in cores:
        inbox += [m for m in sent(core.start())]
    for _ in range(6):  # deliver everything to everyone until quiet
        batch, inbox = inbox, []
        for message in batch:
            for core in cores:
                inbox += sent(bench.feed(core, message))
    values = {core.decided.value for core in cores}
    assert len(values) == 1
    for core in cores:
        assert verify_commit(core.decided.commit, bench.validators, CHAIN)
        assert len(core.decided.commit.signatures) == n  # with f = 0 every validator is needed


# -- equivocation --------------------------------------------------------------------------


def test_duplicate_vote_evidence_is_recorded_and_verifiable():
    bench = Bench()
    core = bench.started(1)
    first, second = bench.prevote(0, 0, V1), bench.prevote(0, 0, V2)
    core.on_vote(first)
    assert core.evidence == ()
    assert core.on_vote(second) == []
    (evidence,) = core.evidence
    assert {evidence.vote_a, evidence.vote_b} == {first, second}  # both votes are kept
    assert evidence.validator == bench.pk(0)
    assert verify_evidence(evidence, bench.validators, CHAIN)
    # more conflicting votes for the same slot add nothing
    core.on_vote(bench.prevote(0, 0, V3))
    core.on_vote(bench.prevote(0, 0, None))
    core.on_vote(second)
    assert len(core.evidence) == 1
    # other slots are separate offences
    core.on_vote(bench.precommit(0, 0, V1))
    core.on_vote(bench.precommit(0, 0, None))
    core.on_vote(bench.prevote(0, 1, V1))
    core.on_vote(bench.prevote(0, 1, V2))
    assert len(core.evidence) == 3 and all(verify_evidence(e, bench.validators, CHAIN) for e in core.evidence)


def test_a_forged_conflicting_vote_is_not_evidence():
    bench = Bench()
    core = bench.started(1)
    core.on_vote(bench.prevote(0, 0, V1))
    assert core.on_vote(_forged_vote(bench, 0, PREVOTE, 0, V2, signer=2)) == []
    assert core.evidence == ()  # nobody can frame validator 0


def test_only_the_first_vote_counts_towards_any_value_totals():
    bench = Bench()
    core = bench.started(1)
    core.on_proposal(bench.proposal(0, V1))  # own prevote
    # validator 0 votes three different ways: still one validator
    actions = bench.feed(core, bench.prevote(0, 0, V1), bench.prevote(0, 0, V2), bench.prevote(0, 0, None))
    assert timers(actions) == []  # 2 of 4 have voted, not a quorum of any
    actions = bench.feed(core, bench.precommit(0, 0, V1), bench.precommit(0, 0, V2), bench.precommit(0, 0, None),
                         bench.precommit(2, 0, V2), bench.precommit(2, 0, V1))
    assert timers(actions) == []  # two precommitters only


def test_an_admitted_second_vote_does_not_add_to_the_any_value_total():
    bench = Bench(n=7)  # quorum 5, f = 2
    core = bench.started(1)
    core.on_proposal(bench.proposal(0, V1))  # own prevote for V1
    actions = bench.feed(core, bench.prevote(0, 0, None), bench.prevote(2, 0, V1), bench.prevote(3, 0, V1))
    # four validators have prevoted; V1 has first votes with power 3 > f, so 0's second vote counts for V1 ...
    second = bench.prevote(0, 0, V1)
    actions += core.on_vote(second)
    assert second in core.messages()
    assert timers(actions) == []  # ... but it is still four validators: no quorum of any [L34]
    assert timers(core.on_vote(bench.prevote(4, 0, None))) == [(prevote_timeout(0), 200)]


def test_a_second_vote_cannot_be_counted_twice_for_one_value():
    bench = Bench(n=7)  # quorum 5, f = 2
    observer = bench.started(None)
    observer.on_proposal(bench.proposal(0, V1))
    bench.feed(observer, bench.precommit(0, 0, None), *(bench.precommit(i, 0, V1) for i in (1, 2, 3)))
    second = bench.precommit(0, 0, V1)  # validator 0 equivocates; V1 has first votes with power 3 > f
    bench.feed(observer, second, second, bench.precommit(0, 0, V1), second)
    assert observer.decided is None  # 4 of 7 for V1, however often the second vote is repeated
    (decision,) = decisions(observer.on_vote(bench.precommit(4, 0, V1)))
    assert [s.validator for s in decision.commit.signatures] == sorted(bench.pk(i) for i in range(5))
    assert verify_commit(decision.commit, bench.validators, CHAIN)


def test_an_equivocators_vote_is_not_counted_for_a_value_without_honest_support():
    bench = Bench()
    core = bench.started(1)
    core.on_proposal(bench.proposal(0, V2))  # own prevote for V2
    # V1 has a first vote from validator 2 only (power 1, not more than f = 1):
    bench.feed(core, bench.prevote(2, 0, V1), bench.prevote(0, 0, None), bench.prevote(3, 0, None))
    before = core.messages()
    bench.feed(core, bench.prevote(0, 0, V1), bench.prevote(3, 0, V1))  # second votes for V1
    assert core.messages() == before  # not counted (but recorded as evidence)
    assert len(core.evidence) == 2


def test_an_equivocators_votes_complete_a_quorum_others_already_acted_on():
    """Validators 2 and 3 saw a quorum of prevotes for V1 with the help of validator 0,
    which told this node something else.  When this node learns of 0's vote for V1
    it must be able to see the same quorum, or it could never accept V1 again."""
    bench = Bench()
    core = bench.started(1)
    core.on_timeout(propose_timeout(0))  # the proposal never reached this node: prevote nil
    bench.feed(core, bench.prevote(0, 0, None), bench.prevote(2, 0, V1), bench.prevote(3, 0, V1))
    assert core.valid_round == -1
    enter_round(bench, core, 2, via=(2, 3))
    assert sent(core.on_proposal(bench.proposal(2, V1, valid_round=0))) == []  # no proof yet
    actions = core.on_vote(bench.prevote(0, 0, V1))  # the equivocator's other vote, relayed
    assert one_vote(actions, PREVOTE).value_id == vid(V1)
    assert len(core.evidence) == 1 and verify_evidence(core.evidence[0], bench.validators, CHAIN)


def test_a_commit_may_contain_an_equivocators_precommit_and_still_verifies():
    bench = Bench()
    core = bench.started(1)
    core.on_proposal(bench.proposal(0, V1))
    bench.feed(core, bench.precommit(0, 0, None), bench.precommit(2, 0, V1), bench.precommit(3, 0, V1))
    assert core.decided is None
    (decision,) = decisions(core.on_vote(bench.precommit(0, 0, V1)))
    assert verify_commit(decision.commit, bench.validators, CHAIN)
    assert [s.validator for s in decision.commit.signatures] == sorted(bench.pk(i) for i in (0, 2, 3))
    assert len(core.evidence) == 1


def test_evidence_is_still_collected_after_the_decision():
    bench = Bench()
    core = bench.started(1)
    bench.feed(core, bench.proposal(0, V1), *(bench.precommit(i, 0, V1) for i in (0, 2, 3)))
    assert core.decided is not None
    assert core.on_vote(bench.precommit(0, 0, V2)) == []
    assert len(core.evidence) == 1 and core.decided.value == V1


# -- bounded memory ------------------------------------------------------------------------


def test_votes_far_ahead_are_not_stored_but_still_allow_a_skip():
    bench = Bench()
    core = bench.started(1, max_round_lookahead=4)
    core.on_vote(bench.prevote(0, 4, None))  # at the edge of the window: stored
    assert len(core.messages()) == 1
    for round_ in (8, 48, 5000):  # rounds that validator 0 proposes
        core.on_vote(bench.prevote(0, round_, None))
        core.on_vote(bench.precommit(0, round_, V1))
        core.on_proposal(bench.proposal(round_, V1))
    assert len(core.messages()) == 1  # beyond the window: nothing is kept
    assert core.round == 0
    core.on_vote(bench.prevote(3, 42, None))  # a second validator far ahead
    assert core.round == 42  # validators 0 and 3 are at round 42 or later
    # the window moved with the round
    core.on_vote(bench.prevote(0, 46, None))
    core.on_vote(bench.prevote(0, 47, None))
    assert len(core.messages()) == 2 and core.round == 42


def test_stored_rounds_are_bounded_by_the_window():
    bench = Bench()
    core = bench.started(1, max_round_lookahead=3)
    for round_ in range(0, 200):
        for i in (0,):  # a single (faulty) validator spraying votes over many rounds
            core.on_vote(bench.prevote(i, round_, None))
            core.on_vote(bench.precommit(i, round_, V1))
    assert core.round == 0
    assert len(core.messages()) == 2 * 4  # rounds 0..3 only


def test_an_equivocating_proposer_cannot_fill_memory():
    bench = Bench()
    core = bench.started(1)
    for k in range(50):
        core.on_proposal(bench.proposal(0, b"ok:spam:%d" % k))
    stored = [m for m in core.messages() if isinstance(m, Proposal)]
    assert len(stored) == MAX_PROPOSALS_PER_ROUND
    # ...but the value that validators actually commit is still accepted
    bench.feed(core, *(bench.precommit(i, 0, V1) for i in (0, 2, 3)))
    (decision,) = decisions(core.on_proposal(bench.proposal(0, V1)))
    assert decision.value == V1


def test_constructor_validates_its_arguments():
    bench = Bench()
    good = dict(chain_id=CHAIN, height=HEIGHT, validators=bench.validators, key=bench.keys[0], app=App())
    ConsensusCore(**good)
    for bad in (
        dict(chain_id=""), dict(chain_id=5), dict(height=-1), dict(height=True), dict(validators=[1]),
        dict(key="key"), dict(sign_guard="guard"), dict(timeouts=None), dict(max_value_bytes=0),
        dict(max_round_lookahead=0), dict(max_round_lookahead=True),
    ):
        with pytest.raises(ConsensusError):
            ConsensusCore(**{**good, **bad})


# -- observers and signing ------------------------------------------------------------------


def test_observer_follows_and_decides_but_never_signs():
    bench = Bench()
    observer = bench.core(None)
    actions = observer.start()
    assert actions == [ScheduleTimeout(propose_timeout(0), 300)]
    all_actions = bench.feed(
        observer,
        bench.proposal(0, V1),
        *(bench.prevote(i, 0, V1) for i in range(4)),
        *(bench.precommit(i, 0, V1) for i in range(3)),
    )
    assert sent(all_actions) == []
    (decision,) = decisions(all_actions)
    assert decision.value == V1 and verify_commit(decision.commit, bench.validators, CHAIN)


def test_a_key_outside_the_validator_set_never_signs():
    bench = Bench()
    outsider = ConsensusCore(
        chain_id=CHAIN, height=HEIGHT, validators=bench.validators, key=SigningKey(b"\x63" * 32), app=App(), timeouts=TIMEOUTS
    )
    actions = outsider.start() + bench.feed(outsider, bench.proposal(0, V1), *(bench.prevote(i, 0, V1) for i in range(4)))
    actions += outsider.on_timeout(propose_timeout(0))
    assert sent(actions) == []


def test_never_two_votes_or_proposals_for_one_slot_in_a_run():
    """Drive one validator through many rounds with every kind of event and check
    everything it signed: at most one proposal, prevote and precommit per round."""
    bench = Bench()
    core = bench.core(1)
    out = core.start()
    for round_ in range(0, 9):
        out += bench.feed(core, bench.proposal(round_, V1), bench.proposal(round_, V2))
        out += bench.feed(core, propose_timeout(round_))
        out += bench.feed(core, *(bench.prevote(i, round_, V1 if round_ % 2 else None) for i in (0, 2, 3)))
        out += bench.feed(core, prevote_timeout(round_))
        out += bench.feed(core, *(bench.prevote(i, round_, V2) for i in (0, 2, 3)))
        out += bench.feed(core, *(bench.precommit(i, round_, None) for i in (0, 2, 3)))
        out += bench.feed(core, precommit_timeout(round_), precommit_timeout(round_))
    assert core.round == 9
    seen = set()
    for message in sent(out):
        slot = (getattr(message, "type", "proposal"), message.round)
        assert slot not in seen, f"signed twice for {slot}"
        seen.add(slot)
    assert {r for kind, r in seen if kind == PREVOTE} == set(range(10))
    assert {r for kind, r in seen if kind == PRECOMMIT} == set(range(9))
    assert {r for kind, r in seen if kind == "proposal"} == {1, 5, 9}  # the rounds validator 1 proposes


def test_a_validator_that_sees_its_own_earlier_vote_does_not_sign_another():
    """A validator that restarted without its guard file hears its own votes from before
    the crash.  Knowing of them, it must not sign different ones for the same slots."""
    bench = Bench()
    core = bench.started(1)
    assert core.on_vote(bench.prevote(1, 0, V2)) == []  # its own earlier prevote, relayed by a peer
    actions = core.on_proposal(bench.proposal(0, V1))
    assert sent(actions) == [] and core.step == PREVOTE  # it would have prevoted V1 now
    assert core.on_vote(bench.precommit(1, 0, None)) == []  # and its own earlier nil precommit
    actions = bench.feed(core, *(bench.prevote(i, 0, V1) for i in (0, 2, 3)))
    assert sent(actions) == [] and core.step == PRECOMMIT  # it would have precommitted V1 now


def test_a_proposer_that_sees_its_own_earlier_proposal_does_not_sign_another():
    bench = Bench()
    core = bench.core(0)
    assert core.on_proposal(bench.proposal(0, V2)) == []  # its own proposal from before a crash
    actions = core.start()
    assert sent(actions, Proposal) == []  # no second proposal for round 0
    assert one_vote(actions, PREVOTE).value_id == vid(V2)
    assert timers(actions) == [(propose_timeout(0), 300)]


def test_the_guard_is_asked_before_every_signature_and_a_refusal_means_silence():
    class Recording(SignGuard):
        def __init__(self):
            super().__init__(None)
            self.calls = []
            self.refuse = set()

        def authorize(self, height, round_, step, digest):
            self.calls.append((height, round_, step))
            if step in self.refuse:
                return False
            return super().authorize(height, round_, step, digest)

    bench = Bench()
    guard = Recording()
    core = bench.core(0, sign_guard=guard)
    actions = core.start()  # proposer: proposal + prevote
    assert guard.calls == [(HEIGHT, 0, PROPOSE), (HEIGHT, 0, PREVOTE)]
    assert len(sent(actions)) == 2
    guard.refuse = {PRECOMMIT}
    actions = bench.feed(core, bench.prevote(1, 0, sent(actions, Proposal)[0].value), bench.prevote(2, 0, sent(actions, Proposal)[0].value))
    assert guard.calls[-1] == (HEIGHT, 0, PRECOMMIT)
    assert sent(actions) == []  # refused: no precommit leaves the node
    assert core.step == PRECOMMIT and core.locked_round == 0  # the state machine still moved on
    mine = [m for m in core.messages() if isinstance(m, Vote) and m.validator == bench.pk(0)]
    assert [m.type for m in mine] == [PREVOTE]  # and it does not count a vote it never cast

    guard = Recording()
    guard.refuse = {PROPOSE, PREVOTE}
    core = bench.core(0, sign_guard=guard)
    actions = core.start()
    assert sent(actions) == [] and timers(actions) == [(propose_timeout(0), 300)]
    assert sent(core.on_timeout(propose_timeout(0))) == []


def test_a_guard_that_cannot_write_means_no_signature():
    class Failing(SignGuard):
        def __init__(self):
            super().__init__(None)

        def authorize(self, height, round_, step, digest):
            raise StorageError("disk full")

    bench = Bench()
    core = bench.core(0, sign_guard=Failing())
    actions = core.start()
    assert sent(actions) == [] and timers(actions) == [(propose_timeout(0), 300)]
    actions = bench.feed(core, propose_timeout(0), *(bench.prevote(i, 0, None) for i in (1, 2, 3)))
    assert sent(actions) == [] and core.step == PRECOMMIT


def test_the_record_is_on_disk_before_the_signature_is_returned(tmp_path):
    """Read the guard file at the moment each signed message is handed to the caller."""
    bench = Bench()
    path = tmp_path / "guard.json"
    core = bench.core(1, sign_guard=SignGuard(path))
    core.start()
    steps = (
        lambda: core.on_proposal(bench.proposal(0, V1)),
        lambda: bench.feed(core, bench.prevote(0, 0, V1), bench.prevote(2, 0, V1)),
    )
    for step in steps:
        (vote,) = sent(step(), Vote)
        on_disk = SignGuard(path).last
        assert (on_disk.height, on_disk.round, on_disk.step) == (HEIGHT, 0, vote.type)
        assert on_disk.digest == core_module.sign_digest(
            SIG_TAG_VOTE, vote_sign_bytes(CHAIN, HEIGHT, 0, vote.type, vote.value_id)
        )


def test_a_core_never_signs_what_its_guard_has_already_passed(tmp_path):
    bench = Bench()
    path = tmp_path / "guard.json"
    assert SignGuard(path).authorize(HEIGHT + 1, 0, PREVOTE, b"\x05" * 32)  # signed at a later height
    core = bench.core(0, sign_guard=SignGuard(path))
    out = core.start()
    out += bench.feed(core, propose_timeout(0), *(bench.prevote(i, 0, None) for i in (1, 2, 3)))
    out += bench.feed(core, *(bench.precommit(i, 0, None) for i in (1, 2, 3)), precommit_timeout(0))
    assert sent(out) == [] and core.round == 1


# -- restart with a sign guard: no double signing, no forgotten lock ------------------------------


def _restart(bench, i, path, **kwargs):
    return bench.core(i, sign_guard=SignGuard(path), **kwargs)


def test_restart_does_not_sign_again_in_rounds_it_already_signed_in(tmp_path):
    bench = Bench()
    path = tmp_path / "guard.json"
    app = App()
    core = _restart(bench, 0, path, app=app)
    before = sent(core.start())  # proposal and prevote in round 0
    assert len(before) == 2
    # crash; the restarted node would build a different value
    again = _restart(bench, 0, path, app=app)
    actions = again.start()
    assert again.round == 1  # starts after the last signed round
    assert sent(actions) == [] and timers(actions) == [(propose_timeout(1), 350)]
    # round 0 messages replayed to it never make it sign in round 0
    actions = bench.feed(again, *before, *(bench.prevote(i, 0, None) for i in (1, 2, 3)),
                         *(bench.precommit(i, 0, None) for i in (1, 2, 3)))
    assert sent(actions) == []
    everything = before + sent(bench.feed(again, bench.proposal(1, V2)))
    slots = [(type(m).__name__, getattr(m, "type", ""), m.round) for m in everything]
    assert len(slots) == len(set(slots)) == 3  # proposal 0, prevote 0, prevote 1


def test_without_a_guard_file_a_restart_double_signs():
    """The sanity check for the test above: memory alone does not survive a restart."""
    bench = Bench()
    app = App()  # the application outlives the crash and builds a new block
    first = sent(bench.core(0, app=app).start())
    second = sent(bench.core(0, app=app).start())
    assert first[0].round == second[0].round == 0 and first[0].value != second[0].value
    assert first[1].value_id != second[1].value_id  # two different prevotes for round 0


def test_restart_after_a_value_precommit_keeps_the_lock(tmp_path):
    """The amnesia attack: a validator precommits V1 in round 0 (so some node may have
    decided V1 with that precommit), crashes, and after the restart is offered V2.
    Forgetting the lock and prevoting V2 could fork the chain."""
    bench = Bench()
    path = tmp_path / "guard.json"
    core = _restart(bench, 2, path)
    core.start()
    actions = lock(bench, core, 0, V1, voters=(0, 1))
    assert one_vote(actions, PRECOMMIT).value_id == vid(V1)

    again = _restart(bench, 2, path)
    again.start()
    assert again.round == 1 and again.locked_round == 0 and again.locked_value is None
    # a different fresh value in round 1: nil
    actions = again.on_proposal(bench.proposal(1, V2))
    assert one_vote(actions, PREVOTE).value_id is None
    # the same in later rounds; it cannot even recognise V1 itself any more (safe, if unhelpful)
    enter_round(bench, again, 3, via=(0, 1))
    actions = again.on_proposal(bench.proposal(3, V1))
    assert one_vote(actions, PREVOTE).value_id is None


@pytest.mark.parametrize("valid_round,accepted", [(0, False), (1, True), (2, True)])
def test_restart_accepts_only_a_proof_of_lock_not_older_than_the_forgotten_lock(tmp_path, valid_round, accepted):
    bench = Bench()
    path = tmp_path / "guard.json"
    core = _restart(bench, 3, path)
    core.start()
    enter_round(bench, core, 1, via=(0, 2))
    lock(bench, core, 1, V1, voters=(0, 1))  # precommits V1 in round 1, then crashes
    again = _restart(bench, 3, path)
    again.start()
    assert (again.round, again.locked_round) == (2, 1)
    bench.feed(again, *(bench.prevote(i, valid_round, V2) for i in (0, 1, 2)))
    enter_round(bench, again, 4, via=(0, 1))
    actions = again.on_proposal(bench.proposal(4, V2, valid_round=valid_round))
    assert one_vote(actions, PREVOTE).value_id == (vid(V2) if accepted else None)


def test_restart_relocks_normally_on_a_new_quorum(tmp_path):
    bench = Bench()
    path = tmp_path / "guard.json"
    core = _restart(bench, 2, path)
    core.start()
    lock(bench, core, 0, V1, voters=(0, 1))
    again = _restart(bench, 2, path)
    again.start()
    again.on_proposal(bench.proposal(1, V2))  # prevotes nil (unknown lock)
    actions = bench.feed(again, *(bench.prevote(i, 1, V2) for i in (0, 1, 3)))
    # [L36] has no lock condition: a quorum of prevotes in the current round re-locks
    assert one_vote(actions, PRECOMMIT).value_id == vid(V2)
    assert (again.locked_round, again.locked_value) == (1, V2)


def test_restart_without_a_value_precommit_is_not_handicapped(tmp_path):
    bench = Bench()
    # crashed after proposing/prevoting in round 0: nothing was precommitted, so no lock exists
    path = tmp_path / "a.json"
    core = _restart(bench, 2, path)
    core.start()
    core.on_proposal(bench.proposal(0, V1))  # prevote only
    again = _restart(bench, 2, path)
    again.start()
    assert (again.round, again.locked_round) == (1, -1)
    assert one_vote(again.on_proposal(bench.proposal(1, V2)), PREVOTE).value_id == vid(V2)
    # crashed after precommitting nil in round 1: a lock from round 0 at the latest
    path = tmp_path / "b.json"
    core = _restart(bench, 2, path)
    core.start()
    enter_round(bench, core, 1, via=(0, 3))
    bench.feed(core, propose_timeout(1), *(bench.prevote(i, 1, None) for i in (0, 1, 3)))
    assert SignGuard(path).last.step == PRECOMMIT
    again = _restart(bench, 2, path)
    again.start()
    assert (again.round, again.locked_round) == (2, 0)


def test_guard_record_of_an_earlier_height_does_not_affect_the_start(tmp_path):
    bench = Bench()
    path = tmp_path / "guard.json"
    assert SignGuard(path).authorize(HEIGHT - 1, 6, PRECOMMIT, b"\x07" * 32)
    core = _restart(bench, 0, path)
    actions = core.start()
    assert core.round == 0 and core.locked_round == -1 and len(sent(actions)) == 2


def test_observer_ignores_the_guard_record(tmp_path):
    bench = Bench()
    path = tmp_path / "guard.json"
    assert SignGuard(path).authorize(HEIGHT, 6, PRECOMMIT, b"\x07" * 32)
    observer = bench.core(None, sign_guard=SignGuard(path))
    observer.start()
    assert observer.round == 0 and observer.locked_round == -1


# -- the locking rule, end to end -------------------------------------------------------------


class Table:
    """Four hand-driven validators.  Roles (by proposer order): A proposes round 0,
    Z (Byzantine, scripted by the test) proposes round 1, B proposes round 2, C round 3."""

    A, Z, B, C = 0, 1, 2, 3

    def __init__(self):
        self.bench = Bench()
        self.cores = {i: self.bench.core(i) for i in (self.A, self.B, self.C)}
        self.out = {i: [] for i in self.cores}  # everything each honest node broadcast
        self.decided = {}

    def apply(self, i, actions):
        self.out[i] += sent(actions)
        for decision in decisions(actions):
            self.decided[i] = decision
        return actions

    def start(self):
        for i, core in self.cores.items():
            self.apply(i, core.start())

    def give(self, to, *messages):
        actions = []
        for i in to:
            actions += self.apply(i, self.bench.feed(self.cores[i], *messages))
        return actions

    def last(self, i, kind, vote_type=None, round_=None):
        found = [m for m in self.out[i] if isinstance(m, kind) and (vote_type is None or m.type == vote_type)
                 and (round_ is None or m.round == round_)]
        assert len(found) == 1, found
        return found[0]


def _locking_scenario(table):
    """Round 0: V gets a quorum of prevotes that A and B see and C does not; A decides V
    with the help of Z's precommit, which Z shows to nobody else.  Round 1: Z proposes W.
    Returns (V, W, the round-1 prevotes of A, B and C)."""
    t, bench = table, table.bench
    A, Z, B, C = t.A, t.Z, t.B, t.C
    t.start()
    proposal = t.last(A, Proposal)
    value = proposal.value
    t.give([B, C], proposal)
    prevotes = {i: t.last(i, Vote, PREVOTE, 0) for i in (A, B, C)}
    assert all(v.value_id == vid(value) for v in prevotes.values())
    # A and B see the quorum (with Z's prevote); C sees only its own and A's prevote
    t.give([A], prevotes[B], bench.prevote(Z, 0, value))
    t.give([B], prevotes[A], bench.prevote(Z, 0, value))
    t.give([C], prevotes[A])
    precommits = {i: t.last(i, Vote, PRECOMMIT, 0) for i in (A, B)}
    assert all(v.value_id == vid(value) for v in precommits.values())
    assert t.cores[C].locked_round == -1 and t.cores[C].step == PREVOTE
    # Z equivocates: precommit for the value to A only, nil to B and C
    t.give([A], precommits[B], bench.precommit(Z, 0, value))
    assert t.decided[A].value == value  # A, B, Z: a quorum
    t.give([B], precommits[A], bench.precommit(Z, 0, None))
    t.give([C], precommits[A], precommits[B], bench.precommit(Z, 0, None))
    assert B not in t.decided and C not in t.decided
    # B and C time out of round 0
    t.give([B, C], precommit_timeout(0))
    assert t.cores[B].round == 1 and t.cores[C].round == 1
    # round 1: Z proposes a different value W and votes for it
    other = b"ok:a-different-value"
    t.give([B, C], bench.proposal(1, other), bench.prevote(Z, 1, other))
    round1 = {i: t.last(i, Vote, PREVOTE, 1) for i in (B, C)}
    t.give([B], round1[C])
    t.give([C], round1[B])
    return value, other, round1


def test_locking_rule_locked_nodes_do_not_prevote_a_different_value_and_safety_holds():
    t = Table()
    value, other, round1 = _locking_scenario(t)
    A, Z, B, C = t.A, t.Z, t.B, t.C
    assert round1[B].value_id is None  # B is locked on the value: nil, not W
    assert round1[C].value_id == vid(other)  # C never saw the quorum, is not locked, and may prevote W
    # W has prevotes from C and Z only: no quorum, so nobody precommits or decides it
    t.give([B, C], t.bench.precommit(Z, 1, other))
    assert B not in t.decided and C not in t.decided
    assert t.cores[B].locked_value == value and t.cores[C].locked_round == -1
    # everything is delivered now (the network heals): B and C decide the same value as A
    everything = [m for i in (A, B, C) for m in t.out[i]] + [t.bench.prevote(Z, 0, value), t.bench.precommit(Z, 0, value)]
    t.give([B, C], *everything)
    assert t.decided[B].value == value and t.decided[C].value == value
    for i in (A, B, C):
        assert verify_commit(t.decided[i].commit, t.bench.validators, CHAIN)
    # ... and Z's double precommit was caught
    assert any(e.validator == t.bench.pk(Z) for e in t.cores[B].evidence)


def test_locking_rule_scenario_forks_if_the_lock_check_is_removed(monkeypatch):
    """The same script with the locking rule disabled: B prevotes W, W gets a quorum and
    B and C decide W while A decided V.  This shows the scenario above really depends
    on the rule (and that these tests can see a fork)."""
    monkeypatch.setattr(ConsensusCore, "_lock_permits", lambda self, value_id, valid_round: True)
    t = Table()
    value, other, round1 = _locking_scenario(t)
    A, Z, B, C = t.A, t.Z, t.B, t.C
    assert round1[B].value_id == vid(other)  # the broken node abandons its lock
    precommits = {i: t.last(i, Vote, PRECOMMIT, 1) for i in (B, C)}
    t.give([B], precommits[C], t.bench.precommit(Z, 1, other))
    t.give([C], precommits[B], t.bench.precommit(Z, 1, other))
    assert t.decided[A].value == value
    assert t.decided[B].value == other and t.decided[C].value == other  # a fork
    assert verify_commit(t.decided[B].commit, t.bench.validators, CHAIN)


def test_locked_value_is_decided_in_a_later_round_through_a_reproposal():
    """Honest nodes only (Z is silent except for one nil precommit).  A and B lock V in
    round 0, C does not see the quorum.  Round 1 has no proposal.  In round 2 the locked
    proposer B re-proposes V with valid round 0 [L15-16]; C prevotes it only once it has
    seen the round-0 quorum of prevotes [L28-30]; then all three decide V."""
    t = Table()
    bench, (A, Z, B, C) = t.bench, (t.A, t.Z, t.B, t.C)
    t.start()
    proposal = t.last(A, Proposal)
    value = proposal.value
    t.give([B, C], proposal)
    prevote0 = {i: t.last(i, Vote, PREVOTE, 0) for i in (A, B, C)}
    t.give([A], prevote0[B], prevote0[C])
    t.give([B], prevote0[A], prevote0[C])
    t.give([C], prevote0[A])  # B's prevote does not reach C
    precommit0 = {i: t.last(i, Vote, PRECOMMIT, 0) for i in (A, B)}
    assert all(v.value_id == vid(value) for v in precommit0.values())
    nil0 = bench.precommit(Z, 0, None)
    t.give([A], precommit0[B], nil0)
    t.give([B], precommit0[A], nil0)
    t.give([A, B], precommit_timeout(0))
    assert not t.decided and t.cores[A].round == t.cores[B].round == 1
    # round 1: the proposer Z is silent
    t.give([A, B], propose_timeout(1))
    prevote1 = {i: t.last(i, Vote, PREVOTE, 1) for i in (A, B)}
    assert prevote1[A].value_id is None and prevote1[B].value_id is None
    t.give([C], prevote1[A], prevote1[B])  # C, stuck in round 0, catches up [L55]
    assert t.cores[C].round == 1 and t.cores[C].locked_round == -1
    t.give([C], propose_timeout(1))
    prevote1[C] = t.last(C, Vote, PREVOTE, 1)
    for i in (A, B, C):
        t.give([j for j in (A, B, C) if j != i], prevote1[i])
    precommit1 = {i: t.last(i, Vote, PRECOMMIT, 1) for i in (A, B, C)}
    assert all(v.value_id is None for v in precommit1.values())
    for i in (A, B, C):
        t.give([j for j in (A, B, C) if j != i], precommit1[i])
    t.give([A, B, C], precommit_timeout(1))
    assert [t.cores[i].round for i in (A, B, C)] == [2, 2, 2]
    # round 2: B proposes its valid value again
    reproposal = t.last(B, Proposal)
    assert (reproposal.round, reproposal.value, reproposal.valid_round) == (2, value, 0)
    t.give([A, C], reproposal)
    assert t.last(A, Vote, PREVOTE, 2).value_id == vid(value)  # A is locked on exactly this value
    assert not [m for m in t.out[C] if m.round == 2]  # C lacks the proof and waits
    t.give([C], prevote0[B])  # the missing round-0 prevote arrives
    prevote2 = {i: t.last(i, Vote, PREVOTE, 2) for i in (A, B, C)}
    assert all(v.value_id == vid(value) for v in prevote2.values())
    for i in (A, B, C):
        t.give([j for j in (A, B, C) if j != i], prevote2[i])
    precommit2 = {i: t.last(i, Vote, PRECOMMIT, 2) for i in (A, B, C)}
    for i in (A, B, C):
        t.give([j for j in (A, B, C) if j != i], precommit2[i])
    assert {t.decided[i].value for i in (A, B, C)} == {value}
    assert all(t.decided[i].round == 2 for i in (A, B, C))
    assert all(verify_commit(t.decided[i].commit, bench.validators, CHAIN) for i in (A, B, C))
