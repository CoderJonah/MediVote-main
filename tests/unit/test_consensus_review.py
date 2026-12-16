"""Round 2 review of the consensus core.

Three kinds of evidence, in this order:

1. A differential test.  ``PaperProcess`` below is Algorithm 1 of "The latest
   gossip on BFT consensus" written down as directly as possible: it keeps every
   message in a list and re-reads the whole list for every ``upon`` rule.  It
   shares no code with ``ConsensusCore``.  Random message schedules are fed to
   both and their outputs and state compared after every single input.

2. An oracle for what the algorithm *permits*, used where exact equality is not
   to be expected (equivocating voters, restarts): every vote, lock and decision
   of the core must be justified by messages that really were delivered,
   counted the way the paper counts.  This is where the two judgement calls of
   round 1, (a) and (b) in the core's docstring, are put under test.

3. Targeted tests for the points of the review brief and for what round 2 adds:
   evidence against equivocating proposers, bounded state behind the current
   round, and an application that raises.
"""

import os
import random
from collections import defaultdict

import pytest

from medivote.chain.commit import PRECOMMIT, PREVOTE, verify_commit
from medivote.chain.consensus import core as core_module
from medivote.chain.consensus.core import (
    MAX_EVIDENCE_PER_VALIDATOR,
    MAX_PROPOSALS_PER_ROUND,
    Broadcast,
    ConsensusCore,
    Decide,
    ScheduleTimeout,
    Timeout,
)
from medivote.chain.consensus.evidence import (
    KIND_DUPLICATE_PROPOSAL,
    KIND_DUPLICATE_VOTE,
    DuplicateProposalEvidence,
    DuplicateVoteEvidence,
    evidence_from_obj,
    evidence_to_obj,
    offence,
    verify_evidence,
)
from medivote.chain.consensus.messages import (
    PROPOSE,
    Proposal,
    ProposalHeader,
    Vote,
    proposal_header_well_formed,
    sign_proposal,
    sign_vote,
    verify_proposal,
    verify_proposal_header,
)
from medivote.chain.consensus.signguard import SignGuard
from medivote.chain.consensus.wal import WriteAheadLog
from medivote.chain.validators import Validator, ValidatorSet
from medivote.codec import canonical_bytes, canonical_loads
from medivote.crypto.sigs import SigningKey
from medivote.errors import ChainError, ConsensusError, CryptoError, EncodingError, StorageError, ValidationError

from .test_consensus_core import (
    BAD,
    CHAIN,
    HEIGHT,
    JUNK,
    TIMEOUTS,
    V1,
    V2,
    V3,
    App,
    Bench,
    decisions,
    enter_round,
    lock,
    one_vote,
    precommit_timeout,
    prevote_timeout,
    propose_timeout,
    sent,
    timers,
    vid,
)

# -- 1. the algorithm, transcribed ----------------------------------------------------------


def is_valid(value):
    return value.startswith(b"ok:")


class PaperProcess:
    """One process of Algorithm 1 for one height.  Slow and plain on purpose.

    Where the paper leaves something open, this follows what the core documents:

    * several enabled rules fire in the order decide, prevote, lock, nil quorum,
      prevote timeout, precommit timeout, round skip;
    * of several proposals for one round the earliest that can be acted on is used,
      and a second proposal for the same value in the same round is ignored;
    * line 55 is read as "validators with more than f of the power sent something
      for a round >= R": move to the highest such R.

    Votes are counted as the paper counts them: one per distinct sender and value.
    """

    def __init__(self, me, powers, proposer_of, app):
        self.me, self.powers, self.proposer_of, self.app = me, powers, proposer_of, app
        total = sum(powers.values())
        self.f = (total - 1) // 3
        self.quorum = total * 2 // 3 + 1
        self.round, self.step = -1, PROPOSE
        self.locked_value, self.locked_round = None, -1
        self.valid_value, self.valid_round = None, -1
        self.decision = None
        self.proposals = []  # (round, value, valid_round), as they arrived
        self.votes = []  # (type, round, value id, sender)
        self.seen = []  # (sender, round) of everything received from others
        self.once = set()
        self.out = []

    # what the process sends and schedules, in order
    def flush(self):
        out, self.out = self.out, []
        return out

    def power(self, senders):
        return sum(self.powers[sender] for sender in set(senders))

    def votes_for(self, vote_type, round_, value_id):
        return self.power(s for t, r, v, s in self.votes if (t, r, v) == (vote_type, round_, value_id))

    def votes_any(self, vote_type, round_):
        return self.power(s for t, r, v, s in self.votes if (t, r) == (vote_type, round_))

    def send_vote(self, vote_type, value_id):
        self.out.append(("vote", vote_type, self.round, value_id))
        self.votes.append((vote_type, self.round, value_id, self.me))

    def start_round(self, round_):  # lines 11-21
        self.round, self.step = round_, PROPOSE
        if self.proposer_of(round_) == self.me:
            value = self.valid_value if self.valid_value is not None else self.app.make_value(HEIGHT, round_)
            self.out.append(("proposal", round_, value, self.valid_round))
            self.proposals.append((round_, value, self.valid_round))
        else:
            self.out.append(("timeout", PROPOSE, round_))

    def start(self):
        self.start_round(0)
        self.settle()
        return self.flush()

    def receive(self, kind, sender, *fields):
        if kind == "proposal":
            round_, value, valid_round = fields
            if not any((r, vid(v)) == (round_, vid(value)) for r, v, _ in self.proposals):
                self.proposals.append((round_, value, valid_round))
        else:
            vote_type, round_, value_id = fields
            if (vote_type, round_, value_id, sender) not in self.votes:
                self.votes.append((vote_type, round_, value_id, sender))
        self.seen.append((sender, round_))
        self.settle()
        return self.flush()

    def timeout(self, step, round_):  # lines 57-67
        if self.decision is None:
            if round_ == self.round:
                if step == PROPOSE and self.step == PROPOSE:
                    self.send_vote(PREVOTE, None)
                    self.step = PREVOTE
                elif step == PREVOTE and self.step == PREVOTE:
                    self.send_vote(PRECOMMIT, None)
                    self.step = PRECOMMIT
                elif step == PRECOMMIT:
                    self.start_round(round_ + 1)
            self.settle()
        return self.flush()

    def settle(self):
        while self.decision is None and self.fire_one_rule():
            pass

    def fire_one_rule(self):
        here = [(v, vr) for r, v, vr in self.proposals if r == self.round]
        # lines 49-54
        for round_ in sorted({r for r, _, _ in self.proposals}):
            for r, value, _ in self.proposals:
                if r == round_ and self.votes_for(PRECOMMIT, r, vid(value)) >= self.quorum and is_valid(value):
                    self.decision = value
                    self.out.append(("decide", r, value))
                    return True
        # lines 22-27 and 28-33
        if self.step == PROPOSE:
            for value, valid_round in here:
                if valid_round == -1:
                    accept = is_valid(value) and (self.locked_round == -1 or self.locked_value == value)
                elif self.votes_for(PREVOTE, valid_round, vid(value)) >= self.quorum:
                    accept = is_valid(value) and (self.locked_round <= valid_round or self.locked_value == value)
                else:
                    continue
                self.send_vote(PREVOTE, vid(value) if accept else None)
                self.step = PREVOTE
                return True
        # lines 36-43
        if self.step in (PREVOTE, PRECOMMIT) and ("36", self.round) not in self.once:
            for value, _ in here:
                if self.votes_for(PREVOTE, self.round, vid(value)) >= self.quorum and is_valid(value):
                    self.once.add(("36", self.round))
                    if self.step == PREVOTE:
                        self.locked_value, self.locked_round = value, self.round
                        self.send_vote(PRECOMMIT, vid(value))
                        self.step = PRECOMMIT
                    self.valid_value, self.valid_round = value, self.round
                    return True
        # lines 44-46
        if self.step == PREVOTE and self.votes_for(PREVOTE, self.round, None) >= self.quorum:
            self.send_vote(PRECOMMIT, None)
            self.step = PRECOMMIT
            return True
        # lines 34-35
        if self.step == PREVOTE and ("34", self.round) not in self.once:
            if self.votes_any(PREVOTE, self.round) >= self.quorum:
                self.once.add(("34", self.round))
                self.out.append(("timeout", PREVOTE, self.round))
                return True
        # lines 47-48
        if ("47", self.round) not in self.once and self.votes_any(PRECOMMIT, self.round) >= self.quorum:
            self.once.add(("47", self.round))
            self.out.append(("timeout", PRECOMMIT, self.round))
            return True
        # lines 55-56
        for round_ in sorted({r for _, r in self.seen if r > self.round}, reverse=True):
            if self.power(s for s, r in self.seen if r >= round_) > self.f:
                self.start_round(round_)
                return True
        return False

    def state(self):
        return (self.round, self.step, self.locked_round, self.locked_value, self.valid_round, self.valid_value)


def plain(actions):
    """The core's actions in the notation of ``PaperProcess``."""
    out = []
    for action in actions:
        if isinstance(action, Broadcast) and isinstance(action.message, Proposal):
            out.append(("proposal", action.message.round, action.message.value, action.message.valid_round))
        elif isinstance(action, Broadcast):
            out.append(("vote", action.message.type, action.message.round, action.message.value_id))
        elif isinstance(action, ScheduleTimeout):
            assert action.delay_ms == TIMEOUTS.delay_ms(action.timeout.step, action.timeout.round)
            out.append(("timeout", action.timeout.step, action.timeout.round))
        else:
            assert isinstance(action, Decide)
            out.append(("decide", action.decision.round, action.decision.value))
    return out


def core_state(core):
    return (core.round, core.step, core.locked_round, core.locked_value, core.valid_round, core.valid_value)


class Schedule:
    """Random messages from the other validators, aimed at where the core is."""

    def __init__(self, rng, bench, me, equivocate=False):
        self.rng, self.bench, self.me = rng, bench, me
        self.others = [i for i in range(bench.n) if i != me]
        self.equivocate = equivocate
        self.values = [V1, V2, V3, BAD]
        self.cast = {}  # (sender, type, round) -> value id of the first vote
        self.proposed = {}  # (round, value id) -> valid_round of the first proposal
        self.prevotes = defaultdict(set)  # (round, value id) -> senders
        self.equivocators = set()  # (sender, type, round)
        self.double_proposers = set()  # rounds

    def learn(self, value):
        if value not in self.values:
            self.values.append(value)

    def round_near(self, current):
        return max(0, self.rng.choice([current - 1, current, current, current, current, current + 1, current + 2]))

    def proposal(self, current):
        rng = self.rng
        round_ = self.round_near(current)
        if round_ % self.bench.n == self.me:
            return None  # only the core signs its own proposals
        value = rng.choice(self.values)
        valid_round = -1
        if round_ > 0 and rng.random() < 0.6:
            proven = [r for (r, v), senders in self.prevotes.items() if v == vid(value) and r < round_ and len(senders) > 1]
            valid_round = rng.choice(proven) if proven and rng.random() < 0.8 else rng.randrange(round_)
        key = (round_, vid(value))
        if key in self.proposed and not self.equivocate:
            valid_round = self.proposed[key]
        if any(r == round_ for r, _ in self.proposed) and key not in self.proposed:
            if not self.equivocate and rng.random() < 0.7:
                return None  # mostly one value per round
            self.double_proposers.add(round_)
        if self.proposed.setdefault(key, valid_round) != valid_round:
            self.double_proposers.add(round_)
        return self.bench.proposal(round_, value, valid_round)

    def vote(self, current, favourite=None):
        rng = self.rng
        if not self.others:
            return None
        sender = rng.choice(self.others)
        vote_type = rng.choice([PREVOTE, PREVOTE, PRECOMMIT])
        round_ = self.round_near(current)
        candidates = [v for (r, v) in self.proposed if r == round_]
        pick = rng.random()
        if favourite is not None and pick < 0.5:
            value_id = favourite
        elif candidates and pick < 0.75:
            value_id = rng.choice(candidates)
        elif pick < 0.9:
            value_id = None
        else:
            value_id = vid(rng.choice(self.values))
        slot = (sender, vote_type, round_)
        first = self.cast.setdefault(slot, value_id)
        if first != value_id:
            if self.equivocate and rng.random() < 0.5:
                self.equivocators.add(slot)
            else:
                value_id = first
        if vote_type == PREVOTE and value_id is not None:
            self.prevotes[(round_, value_id)].add(sender)
        return self.bench.vote(sender, vote_type, round_, value_id)

    def garbage(self, current):
        """Messages no correct process would act on: the core must ignore them."""
        rng, bench = self.rng, self.bench
        round_ = self.round_near(current)
        if not self.others:
            return Timeout(HEIGHT, round_ + 7, PROPOSE)
        sender = rng.choice(self.others)
        stranger = SigningKey(bytes([200 + rng.randrange(40)]) * 32)
        good = bench.vote(sender, PREVOTE, round_, V1)
        not_proposer = (round_ + 1 + rng.randrange(bench.n - 1)) % bench.n
        return rng.choice(
            [
                bench.vote(sender, PRECOMMIT, round_, V1, height=HEIGHT + 1),
                bench.vote(sender, PRECOMMIT, round_, V1, chain="other-chain"),
                sign_vote(stranger, CHAIN, PRECOMMIT, HEIGHT, round_ + 3, vid(V1)),
                Vote(good.type, good.height, good.round, good.value_id, good.validator, bytes(64)),
                Vote(good.type, good.height, good.round, vid(V2), good.validator, good.signature),
                bench.proposal(round_, V1, signer=not_proposer),
                bench.proposal(round_, JUNK),
                bench.proposal(round_, V1, height=HEIGHT - 1),
                Proposal(HEIGHT, round_, V1, round_, bench.pk(round_ % bench.n), bench.proposal(round_, V1).signature),
                Timeout(HEIGHT, round_ + 7, PROPOSE),
                Timeout(HEIGHT + 1, current, PRECOMMIT),
            ]
        )


def differential_run(seed, n=4, powers=None, steps=140):
    rng = random.Random(seed)
    bench = Bench(n, powers)
    me = rng.randrange(n)
    weights = {i: (powers or [1] * n)[i] for i in range(n)}
    core = bench.core(me)
    paper = PaperProcess(me, weights, lambda round_: round_ % n, App(f"v{me}"))
    schedule = Schedule(rng, bench, me)
    seen = defaultdict(int)
    pending = []

    def step(core_actions, paper_actions):
        got = plain(core_actions)
        assert got == paper_actions, (seed, got, paper_actions)
        assert core_state(core) == paper.state(), seed
        for action in got:
            if action[0] == "timeout":
                pending.append(Timeout(HEIGHT, action[2], action[1]))
            elif action[0] == "proposal":
                schedule.learn(action[2])
                schedule.proposed.setdefault((action[1], vid(action[2])), action[3])
                seen["proposed with a proof of lock"] += action[3] >= 0
            elif action[0] == "vote" and action[3] is not None:
                seen[f"{action[1]} for a value"] += 1
            elif action[0] == "decide":
                seen["decided"] += 1
        return got

    step(core.start(), paper.start())
    for _ in range(steps):
        before = core_state(core)
        pick = rng.random()
        if pick < 0.12 and pending:
            timeout = pending.pop(rng.randrange(len(pending)))
            step(core.on_timeout(timeout), paper.timeout(timeout.step, timeout.round))
        elif pick < 0.2:
            junk = schedule.garbage(core.round)
            assert bench.feed(core, junk) == [], (seed, junk)
            assert core_state(core) == before
        elif pick < 0.4:
            proposal = schedule.proposal(core.round)
            if proposal is not None:
                sender = proposal.round % n
                step(
                    core.on_proposal(proposal),
                    paper.receive("proposal", sender, proposal.round, proposal.value, proposal.valid_round),
                )
        else:
            here = [v for (r, v) in schedule.proposed if r == core.round]
            vote = schedule.vote(core.round, favourite=here[0] if here else None)
            if vote is not None:
                sender = [i for i in range(n) if bench.pk(i) == vote.validator][0]
                step(core.on_vote(vote), paper.receive("vote", sender, vote.type, vote.round, vote.value_id))
        after = core_state(core)
        seen["rounds skipped"] += after[0] > before[0] + 1
        seen["relocked on another value"] += before[3] is not None and after[3] not in (None, before[3])
        if core.decided is not None:
            assert verify_commit(core.decided.commit, bench.validators, CHAIN)
            assert core.decided.commit.block_hash == vid(core.decided.value)
    assert core.evidence == ()  # no voter equivocated in these runs; some proposers did
    assert {e.proposal_a.round for e in core.proposal_evidence} <= schedule.double_proposers
    seen["proposal evidence"] += len(core.proposal_evidence)
    return seen


def test_the_core_and_the_transcribed_algorithm_agree_step_by_step():
    """Same inputs, same outputs in the same order, same state after every input."""
    totals = defaultdict(int)
    for seed in range(24):
        for key, count in differential_run(seed).items():
            totals[key] += count
    # the schedules do reach the parts of the algorithm (relocking: the scripted run below)
    assert totals["decided"] >= 8
    assert totals["prevote for a value"] >= 100 and totals["precommit for a value"] >= 17
    assert totals["proposed with a proof of lock"] >= 15
    assert totals["rounds skipped"] >= 40


def test_the_core_and_the_transcribed_algorithm_agree_on_a_relock():
    """A path the random schedules seldom take, by hand: locked on V1 in round 0, the node
    prevotes nil for V2 in round 1, sees a quorum of prevotes for V2 there, and so locks on
    V2 instead [L36-41] and decides it."""
    bench = Bench()
    me, n = 3, 4
    core = bench.core(me)
    paper = PaperProcess(me, {i: 1 for i in range(n)}, lambda round_: round_ % n, App(f"v{me}"))

    def same(core_actions, paper_actions):
        assert plain(core_actions) == paper_actions
        assert core_state(core) == paper.state()
        return plain(core_actions)

    def proposal(round_, value, valid_round=-1):
        message = bench.proposal(round_, value, valid_round)
        return same(core.on_proposal(message), paper.receive("proposal", round_ % n, round_, value, valid_round))

    def vote(sender, vote_type, round_, value):
        message = bench.vote(sender, vote_type, round_, value)
        return same(core.on_vote(message), paper.receive("vote", sender, vote_type, round_, vid(value)))

    same(core.start(), paper.start())
    assert proposal(0, V1) == [("vote", PREVOTE, 0, vid(V1))]
    vote(0, PREVOTE, 0, V1)
    assert ("vote", PRECOMMIT, 0, vid(V1)) in vote(1, PREVOTE, 0, V1)
    assert (core.locked_round, core.locked_value) == (0, V1)
    vote(0, PRECOMMIT, 0, None)
    assert vote(1, PRECOMMIT, 0, None) == [("timeout", PRECOMMIT, 0)]
    same(core.on_timeout(Timeout(HEIGHT, 0, PRECOMMIT)), paper.timeout(PRECOMMIT, 0))
    assert core.round == 1
    assert proposal(1, V2) == [("vote", PREVOTE, 1, None)]  # locked on V1: nil
    vote(0, PREVOTE, 1, V2)
    vote(1, PREVOTE, 1, V2)
    assert ("vote", PRECOMMIT, 1, vid(V2)) in vote(2, PREVOTE, 1, V2)
    assert (core.locked_round, core.locked_value, core.valid_round, core.valid_value) == (1, V2, 1, V2)
    vote(0, PRECOMMIT, 1, V2)
    assert vote(1, PRECOMMIT, 1, V2)[-1][0] == "decide"
    assert core.decided.value == V2 and core.decided.round == 1


@pytest.mark.parametrize(
    "n,powers",
    [(1, None), (2, None), (3, None), (5, None), (7, None), (4, [5, 1, 1, 1]), (5, [3, 3, 2, 1, 1]), (6, [1, 2, 3, 4, 5, 6])],
    ids=["n1", "n2", "n3", "n5", "n7", "one-heavy", "weighted5", "weighted6"],
)
def test_the_core_and_the_transcribed_algorithm_agree_for_other_validator_sets(n, powers):
    for seed in range(5):
        differential_run(1000 + seed, n, powers, steps=100)


@pytest.mark.slow
def test_the_core_and_the_transcribed_algorithm_agree_long(tmp_path, quick_disk):
    """More of the same, and of the oracle runs below, than the default run has time for."""
    for seed in range(24):
        differential_run(5000 + seed, random.Random(seed).choice([4, 4, 5, 7]), None, steps=250)
    for seed in range(24):
        adversarial_run(5000 + seed, n=random.Random(seed).choice([4, 4, 5, 7]), steps=250)
        adversarial_run(5000 + seed, tmp_path, mode="guard")
        adversarial_run(6000 + seed, tmp_path, mode="wal", max_round_lookbehind=random.Random(seed).choice([None, 1, 3]))


# -- 2. what the algorithm permits ----------------------------------------------------------


class Oracle:
    """Judges one validator from the outside.

    It is told every message delivered to the validator and every action the
    validator takes, over all its incarnations, and checks the three properties
    the agreement proof needs (P1-P3 in the core's docstring) plus the decision
    rule, counting votes as the paper does: every distinct signer of a vote for
    a value counts for that value, whatever else that signer signed.
    """

    def __init__(self, bench, me):
        self.bench, self.me = bench, me
        self.power_of = bench.validators.power_of
        self.quorum = bench.validators.quorum_power
        self.fault_bound = bench.validators.max_faulty_power
        self.reset()
        self.watch_lock = True  # judge the lock itself, not only what is signed
        self.own = {}  # (kind, round) -> the one message this validator signed there
        self.precommitted = []  # (round, value id): every precommit for a value, all incarnations
        self.signers = defaultdict(set)  # (type, round, value id) -> every validator that ever signed it

    def reset(self):
        """A restart without a log: the new incarnation has seen nothing."""
        self.proposals = defaultdict(list)  # round -> [(value, valid_round)]
        self.voters = defaultdict(set)  # (type, round, value id) -> validators, as delivered to this incarnation
        self.rounds = {}  # validator -> highest round of anything it sent

    def power(self, vote_type, round_, value_id):
        return sum(self.power_of(validator) for validator in self.voters[(vote_type, round_, value_id)])

    def delivered(self, message):
        """Called for well-formed, correctly signed messages only."""
        if isinstance(message, Proposal):
            self.proposals[message.round].append((message.value, message.valid_round))
            sender = message.proposer
        else:
            self.voters[(message.type, message.round, message.value_id)].add(message.validator)
            self.signers[(message.type, message.round, message.value_id)].add(message.validator)
            sender = message.validator
        self.rounds[sender] = max(self.rounds.get(sender, -1), message.round)

    def check(self, core, before, actions, restarted=False):
        round_before, _, locked_round, locked_value, _, _ = before
        locked_id = vid(locked_value)
        for action in actions:
            if isinstance(action, Decide):
                decision = action.decision
                value_id = vid(decision.value)
                assert is_valid(decision.value)
                assert any(value == decision.value for value, _ in self.proposals[decision.round])
                assert self.power(PRECOMMIT, decision.round, value_id) >= self.quorum  # lines 49-50
                assert verify_commit(decision.commit, self.bench.validators, CHAIN)
                assert (decision.commit.round, decision.commit.block_hash) == (decision.round, value_id)
                signers = {sig.validator for sig in decision.commit.signatures}
                assert signers <= self.signers[(PRECOMMIT, decision.round, value_id)]
                continue
            if not isinstance(action, Broadcast):
                continue
            message = action.message
            kind = "proposal" if isinstance(message, Proposal) else message.type
            # P1: one message per (round, step), over all incarnations
            assert self.own.setdefault((kind, message.round), message) == message, "P1"
            self.delivered(message)
            if isinstance(message, Proposal) or message.value_id is None:
                continue
            value_id = message.value_id
            proposals = [(v, vr) for v, vr in self.proposals[message.round] if vid(v) == value_id]
            assert proposals and is_valid(proposals[0][0])
            if message.type == PRECOMMIT:
                # P2: only on a quorum of prevotes for that value in that round (line 36)
                assert self.power(PREVOTE, message.round, value_id) >= self.quorum, "P2"
                self.precommitted.append((message.round, value_id))
                continue
            # the prevote rule of lines 22-33, from the state the validator was in
            def allowed(valid_round):
                if valid_round == -1:
                    return locked_round == -1 or locked_id == value_id
                if self.power(PREVOTE, valid_round, value_id) < self.quorum:
                    return False
                return locked_round <= valid_round or locked_id == value_id

            assert any(allowed(valid_round) for _, valid_round in proposals), "L22-33"
            # P3: against every precommit for another value this validator ever signed, a quorum of
            # prevotes for the new value from a round in between
            for round_, other_id in self.precommitted:
                if other_id != value_id:
                    assert any(
                        (t, r, v) == (PREVOTE, r, value_id)
                        and round_ <= r < message.round
                        and self.power(PREVOTE, r, value_id) >= self.quorum
                        for t, r, v in list(self.voters)
                    ), f"P3: precommitted another value in round {round_}, prevotes this one in round {message.round}"
        # the round only moves by a precommit timeout or when more than f of the power is ahead
        if not restarted and core.round > round_before + 1:
            ahead = sum(self.power_of(v) for v, r in self.rounds.items() if r >= core.round and v != self.bench.pk(self.me))
            assert ahead > self.fault_bound
        # what the core counts for a value is never more than the paper would count (judgement call (a))
        for round_, state in core._rounds.items():
            for vote_type in (PREVOTE, PRECOMMIT):
                votes = state.votes(vote_type)
                for value_id, power in votes.power.items():
                    assert set(votes.by_value[value_id]) <= self.signers[(vote_type, round_, value_id)], "counting"
                    assert power == sum(self.power_of(v) for v in votes.by_value[value_id]), "counting"
                assert votes.total == sum(self.power_of(v) for v in votes.first), "counting"
        # the lock covers every value this validator precommitted (unknown counts as "any")
        for round_, value_id in self.precommitted if self.watch_lock else ():
            assert core.locked_round > round_ or (
                core.locked_round == round_ and vid(core.locked_value) in (None, value_id)
            ), "lock"


def adversarial_run(seed, tmp_path=None, mode="none", n=4, powers=None, steps=160, lock_may_fall=False, **core_options):
    """One validator against everything: equivocating voters and proposers, rounds far ahead,
    garbage, and (``mode`` "guard" or "wal") restarts from its files at random moments."""
    rng = random.Random(seed)
    bench = Bench(n, powers)
    me = rng.randrange(n)
    oracle = Oracle(bench, me)
    oracle.watch_lock = not lock_may_fall
    schedule = Schedule(rng, bench, me, equivocate=True)
    files = {}
    stats = defaultdict(int)

    def boot():
        if files.get("wal") is not None:
            files["wal"].close()
        kwargs = dict(core_options)
        if mode != "none":
            kwargs["sign_guard"] = SignGuard(tmp_path / f"guard{seed}")
        if mode == "wal":
            files["wal"] = kwargs["wal"] = WriteAheadLog(tmp_path / f"wal{seed}")
        return bench.core(me, app=files.setdefault("app", App(f"v{me}")), **kwargs)

    core = boot()
    pending = []

    def took(before, actions, restarted=False):
        oracle.check(core, before, actions, restarted)
        for action in actions:
            if isinstance(action, ScheduleTimeout):
                pending.append(action.timeout)
            elif isinstance(action, Broadcast) and isinstance(action.message, Proposal):
                schedule.learn(action.message.value)
                schedule.proposed.setdefault((action.message.round, vid(action.message.value)), action.message.valid_round)
            elif isinstance(action, Decide):
                stats["decided"] += 1

    took(core_state(core), core.start())
    for _ in range(steps):
        before, same = core_state(core), core
        pick = rng.random()
        if pick < 0.04 and mode != "none":
            held = core.messages()
            core = boot()
            stats["restarts"] += 1
            if mode == "guard":
                oracle.reset()
                stats["restarts while locked"] += before[2] >= 0
            else:
                assert core_state(core)[2:] == before[2:]  # the log gives lock and valid value back
                assert core.round == before[0]
                assert set(core.messages()) <= set(held)
            pending.clear()
            took(core_state(core), core.start(), restarted=True)
        elif pick < 0.14 and pending:
            took(before, core.on_timeout(pending.pop(rng.randrange(len(pending)))))
        elif pick < 0.2:
            assert bench.feed(core, schedule.garbage(core.round)) == []
            assert core_state(core) == before
        elif pick < 0.24:  # something far beyond the window: counts as a sighting, is not stored
            sender = rng.choice(schedule.others)
            vote = bench.vote(sender, rng.choice([PREVOTE, PRECOMMIT]), core.round + 17 + rng.randrange(1000), None)
            oracle.delivered(vote)
            size = len(core.messages())
            took(before, core.on_vote(vote))
            assert len(core.messages()) == size or core.round > before[0]
        elif pick < 0.42:
            proposal = schedule.proposal(core.round)
            if proposal is not None:
                oracle.delivered(proposal)
                took(before, core.on_proposal(proposal))
        else:
            here = [v for (r, v) in schedule.proposed if r == core.round]
            vote = schedule.vote(core.round, favourite=here[0] if here else None)
            oracle.delivered(vote)
            took(before, core.on_vote(vote))
        after = core_state(core)
        assert after[2] >= before[2] or lock_may_fall  # the lock never moves back, not even over a restart
        if core is same:
            assert after[0] >= before[0] and after[4] >= before[4]
    # evidence: only against those who did equivocate, and every piece verifies
    for evidence in core.evidence:
        slot = [i for i in range(n) if bench.pk(i) == evidence.validator][0], evidence.vote_a.type, evidence.vote_a.round
        assert slot in schedule.equivocators and slot[0] != me
        assert verify_evidence(evidence, bench.validators, CHAIN)
    for evidence in core.proposal_evidence:
        assert evidence.proposal_a.round in schedule.double_proposers
        assert evidence.validator != bench.pk(me)
        assert verify_evidence(evidence, bench.validators, CHAIN)
    stats["vote evidence"] = len(core.evidence)
    stats["proposal evidence"] = len(core.proposal_evidence)
    stats["value precommits"] = len(oracle.precommitted)
    if files.get("wal") is not None:
        files["wal"].close()
    return stats, core


@pytest.fixture
def quick_disk(monkeypatch):
    """No waiting for the disk.  These tests kill a validator by abandoning its objects, never
    its machine, so nothing that was written can be lost and ``fsync`` is only time.  (That
    every write is followed by one is tested where the log and the guard are tested.)"""
    monkeypatch.setattr(os, "fsync", lambda fd: None)


def summed(runs):
    totals = defaultdict(int)
    for stats, _ in runs:
        for key, count in stats.items():
            totals[key] += count
    return totals


def test_judgement_call_a_equivocators_never_make_the_core_overstep_the_algorithm():
    """With voters and proposers that equivocate freely, everything the core does is still
    justified by distinct signers (P2, the decision rule), and its counts never exceed the
    paper's.  Evidence appears only against those who equivocated."""
    totals = summed(adversarial_run(seed) for seed in range(15))
    assert totals["decided"] >= 2 and totals["value precommits"] >= 10
    assert totals["vote evidence"] >= 80 and totals["proposal evidence"] >= 50


@pytest.mark.parametrize("n,powers", [(7, None), (4, [5, 1, 1, 1]), (6, [1, 2, 3, 4, 5, 6])], ids=["n7", "heavy", "weighted"])
def test_judgement_call_a_with_other_validator_sets(n, powers):
    totals = summed(adversarial_run(300 + seed, n=n, powers=powers) for seed in range(6))
    assert totals["vote evidence"] >= 20 and totals["proposal evidence"] >= 10


def test_judgement_call_b_restarts_from_the_sign_guard_alone_keep_p1_and_p3(tmp_path, quick_disk):
    """The validator forgets everything but its last signature, again and again, while the
    others equivocate.  It never signs twice in a slot (P1) and never prevotes a value that
    conflicts with an earlier precommit of its own without a quorum of prevotes from a round
    in between (P3), judged only from what the incarnation that prevoted was shown."""
    totals = summed(adversarial_run(seed, tmp_path, mode="guard") for seed in range(12))
    assert totals["restarts"] >= 90 and totals["restarts while locked"] >= 60
    assert totals["value precommits"] >= 8


def test_restarts_from_the_log_keep_the_same_properties_and_the_lock(tmp_path, quick_disk):
    totals = summed(adversarial_run(seed, tmp_path, mode="wal") for seed in range(8))
    assert totals["restarts"] >= 50 and totals["value precommits"] >= 12 and totals["decided"] >= 3


def test_the_same_properties_hold_with_pruning(tmp_path, quick_disk):
    totals = summed(adversarial_run(seed, tmp_path, mode="wal", max_round_lookbehind=1) for seed in range(6))
    totals2 = summed(adversarial_run(seed, max_round_lookbehind=2, steps=250) for seed in range(6))
    assert totals["value precommits"] >= 6 and totals["restarts"] >= 30 and totals2["value precommits"] >= 6


def test_the_oracle_notices_a_broken_lock_rule(monkeypatch):
    """The tests above would be worth little if they could not fail."""
    monkeypatch.setattr(ConsensusCore, "_lock_permits", lambda self, value_id, valid_round: True)
    with pytest.raises(AssertionError, match="L22-33"):
        for seed in range(50):
            adversarial_run(seed)


def test_the_oracle_notices_a_restart_that_forgets_the_lock(tmp_path, monkeypatch, quick_disk):
    """Judgement call (b) with the assumed lock taken out: the restarted validator starts
    the round after its last signature as if it had never locked.  P3 fails, which is the
    property the agreement proof needs: the "unknown lock" is what makes (b) safe."""

    def start_round(self, round_, original=ConsensusCore._start_round):
        if not self._rounds:
            self._locked_round = -1  # the first round of an incarnation: forget what start() assumed
        original(self, round_)

    monkeypatch.setattr(ConsensusCore, "_start_round", start_round)
    with pytest.raises(AssertionError, match="lock"):  # seen in the state at once ...
        for seed in range(60):
            adversarial_run(seed, tmp_path, mode="guard")
    with pytest.raises(AssertionError, match="P3"):  # ... and, looking only at what it signs, in a prevote
        for seed in range(60):
            adversarial_run(1000 + seed, tmp_path, mode="guard", lock_may_fall=True)


def test_the_oracle_notices_a_precommit_without_a_quorum(monkeypatch):
    monkeypatch.setattr(ConsensusCore, "_prevote_quorum", lambda self, round_, value_id: True)
    with pytest.raises(AssertionError, match="P2|L22-33"):
        for seed in range(50):
            adversarial_run(seed)


def test_the_oracle_notices_counting_a_vote_twice(monkeypatch):
    monkeypatch.setattr(core_module._VoteSet, "counted", lambda self, validator, value_id: False)
    with pytest.raises(AssertionError, match="counting"):
        for seed in range(50):
            adversarial_run(seed)


# -- 3. the review points, one by one ---------------------------------------------------------


def test_L28_needs_a_quorum_for_exactly_that_value_in_exactly_that_round():
    """The proposal says "V2 had a quorum of prevotes in round 1".  Nothing but that makes the
    core prevote V2: not a quorum for another value, another round, nil, or of precommits."""
    near_misses = {
        "one short": lambda b: [b.prevote(0, 1, V2), b.prevote(1, 1, V2)],
        "another value": lambda b: [b.prevote(i, 1, V3) for i in (0, 1, 2)],
        "the round before": lambda b: [b.prevote(i, 0, V2) for i in (0, 1, 2)],
        "the round after": lambda b: [b.prevote(i, 2, V2) for i in (0, 1, 2)],
        "nil": lambda b: [b.prevote(i, 1, None) for i in (0, 1, 2)],
        "precommits": lambda b: [b.precommit(i, 1, V2) for i in (0, 1, 2)],
        "split": lambda b: [b.prevote(0, 1, V2), b.prevote(1, 1, V2), b.prevote(2, 1, V3)],
        "one validator three times": lambda b: [b.prevote(0, 1, V2)] * 3,
        "another height": lambda b: [b.prevote(i, 1, V2, height=HEIGHT + 1) for i in (0, 1, 2)],
    }
    for name, votes in near_misses.items():
        bench = Bench()
        core = bench.started(3)
        enter_round(bench, core, 2, via=(0, 1))
        actions = bench.feed(core, *votes(bench), bench.proposal(2, V2, valid_round=1))
        assert sent(actions) == [], name  # it waits for the proof
        assert one_vote(bench.feed(core, propose_timeout(2)), PREVOTE).value_id is None, name
    bench = Bench()
    core = bench.started(3)
    enter_round(bench, core, 2, via=(0, 1))
    actions = bench.feed(core, *(bench.prevote(i, 1, V2) for i in (0, 1, 2)), bench.proposal(2, V2, valid_round=1))
    assert one_vote(actions, PREVOTE).value_id == vid(V2)


def test_the_unlock_rule_exactly():
    """Locked on V1 in round 1.  A different value needs a proof from round 1 or later; the
    locked value itself needs none; an older proof, however real, does not unlock."""
    cases = [
        # proposal in round 4: (value, valid_round); a quorum of prevotes is shown for; the core prevotes
        ((V1, -1), None, V1),  # the locked value, new proposal
        ((V1, 0), (0, V1), V1),  # the locked value with an old proof
        ((V2, -1), None, None),  # another value without proof
        ((V2, 0), (0, V2), None),  # another value with a proof older than the lock
        ((V2, 2), (2, V2), V2),  # ... with a proof from a later round
        ((V2, 3), (3, V2), V2),
        ((V2, 2), (2, V3), None),  # a proof for something else: not acted on, nil at the timeout
        ((V2, 2), (3, V2), None),  # a proof from another round than the proposal names
    ]
    for (value, valid_round), proof, expected in cases:
        bench = Bench()
        core = bench.started(3)
        enter_round(bench, core, 1, via=(0, 1))
        lock(bench, core, 1, V1, voters=(0, 1))
        enter_round(bench, core, 4, via=(0, 1))  # (round 3 would be its own to propose in)
        if proof is not None:
            bench.feed(core, *(bench.prevote(i, proof[0], proof[1]) for i in (0, 1, 2)))
        actions = bench.feed(core, bench.proposal(4, value, valid_round=valid_round), propose_timeout(4))
        assert one_vote(actions, PREVOTE).value_id == vid(expected), (value, valid_round, proof)
        assert (core.locked_round, core.locked_value) == (1, V1)  # prevoting never changes the lock


def test_the_unlock_rule_at_its_boundary():
    """``lockedRound <= vr`` with equality: a proof for another value from the very round of
    the lock.  That takes two quorums in one round, hence more than f equivocators; the rule is
    still the paper's, and the core follows it to the letter."""
    bench = Bench()
    core = bench.started(3)
    enter_round(bench, core, 1, via=(0, 1))
    # validators 0 and 2 prevote V2 first; the core and validator 1 prevote V1; then 0 adds V1 and 1 adds V2
    bench.feed(core, bench.prevote(0, 1, V2), bench.prevote(2, 1, V2), bench.proposal(1, V1), bench.prevote(1, 1, V1))
    assert core.locked_round == -1
    assert one_vote(bench.feed(core, bench.prevote(0, 1, V1)), PRECOMMIT).value_id == vid(V1)
    bench.feed(core, bench.prevote(1, 1, V2))
    assert (core.locked_round, core.locked_value) == (1, V1) and len(core.evidence) == 2
    enter_round(bench, core, 4, via=(0, 1))
    actions = bench.feed(core, bench.proposal(4, V2, valid_round=1))
    assert one_vote(actions, PREVOTE).value_id == vid(V2)
    # one round earlier it would not do
    other = bench.started(3)
    bench.feed(other, *(bench.prevote(i, 0, V2) for i in (0, 1, 2)))
    enter_round(bench, other, 1, via=(0, 1))
    lock(bench, other, 1, V1, voters=(0, 1))
    enter_round(bench, other, 4, via=(0, 1))
    assert one_vote(bench.feed(other, bench.proposal(4, V2, valid_round=0)), PREVOTE).value_id is None


def test_once_per_round_rules_fire_once():
    """Lines 34, 36 and 47 say "for the first time".  More votes of the same kind change nothing."""
    bench = Bench(7)
    core = bench.started(6)
    actions = bench.feed(core, bench.proposal(0, V1))
    assert one_vote(actions, PREVOTE).value_id == vid(V1)
    # five prevotes (with ours) for anything: the prevote timer, once
    actions = bench.feed(core, bench.prevote(0, 0, V1), bench.prevote(1, 0, None), bench.prevote(2, 0, None), bench.prevote(3, 0, V1))
    assert timers(actions) == [(prevote_timeout(0), 200)]
    assert timers(bench.feed(core, bench.prevote(4, 0, V1))) == []
    # the fifth prevote for V1: lock and precommit, once
    actions = bench.feed(core, bench.prevote(5, 0, V1))
    assert one_vote(actions, PRECOMMIT).value_id == vid(V1) and core.locked_round == 0
    assert bench.feed(core, bench.prevote(1, 0, V1), bench.prevote(2, 0, V1)) == []  # equivocators add nothing new
    # five precommits for anything: the precommit timer, once
    actions = bench.feed(core, *(bench.precommit(i, 0, None) for i in range(4)))
    assert timers(actions) == [(precommit_timeout(0), 100)]
    assert bench.feed(core, bench.precommit(4, 0, None), bench.precommit(5, 0, None)) == []
    # a timer that fired cannot be fired again, and never one that was not set
    assert core.round == 0
    assert bench.feed(core, precommit_timeout(0)) and core.round == 1
    assert bench.feed(core, precommit_timeout(0), precommit_timeout(1), prevote_timeout(1)) == []
    assert core.round == 1


def test_round_skipping_needs_more_than_f_of_the_power():
    """Seven validators with power 3,1,1,1,1,1,2: total 10, f = 3.  Any set of validators with
    power 3 or less can send what it likes and the core stays; power 4 moves it."""
    powers = [3, 1, 1, 1, 1, 1, 2]
    for byzantine in ([0], [1, 2, 3], [6, 1], [5, 6]):
        bench = Bench(7, powers)
        assert bench.validators.max_faulty_power == 3 and sum(powers[i] for i in byzantine) <= 3
        core = bench.started(4)
        flood = []
        for round_ in (1, 2, 5, 16, 17, 400, 2**31 - 1):
            for index in byzantine:
                flood += [bench.prevote(index, round_, None), bench.precommit(index, round_, V1), bench.prevote(index, round_, V2)]
                if round_ % 7 == index:
                    flood += [bench.proposal(round_, V1), bench.proposal(round_, V2)]
        assert [a for a in bench.feed(core, *flood, *flood) if not isinstance(a, ScheduleTimeout)] == []
        assert core.round == 0
        # forged and foreign messages add nothing
        stranger = SigningKey(b"\x99" * 32)
        honest = [i for i in range(7) if i not in byzantine and i != 4]
        forged = bench.prevote(honest[0], 9, None)
        forged = Vote(forged.type, forged.height, forged.round, forged.value_id, forged.validator, bytes(64))
        bench.feed(core, forged, sign_vote(stranger, CHAIN, PREVOTE, HEIGHT, 9, None), bench.prevote(honest[0], 9, None, height=HEIGHT + 1))
        assert core.round == 0
        # one honest validator of enough power in round 3: now more than f is ahead, the core follows it there
        needed = [i for i in honest if sum(powers[j] for j in byzantine) + powers[i] > 3][0]
        bench.feed(core, bench.prevote(needed, 3, None))
        assert core.round == 3  # the highest round that more than f of the power has reached, not 2**31 - 1


def test_a_skip_goes_to_the_round_the_honest_power_is_in_not_beyond():
    bench = Bench(4)
    core = bench.started(3)
    bench.feed(core, bench.prevote(0, 1000, None))  # one Byzantine validator, very far ahead
    assert core.round == 0 and len(core.messages()) == 0  # counted as a sighting, not stored
    bench.feed(core, bench.prevote(1, 5, None))
    assert core.round == 5
    bench.feed(core, bench.prevote(2, 7, None), bench.prevote(2, 7, None))
    assert core.round == 7  # validators 0 and 2 are at 7 or later
    bench.feed(core, bench.prevote(0, 2000, None), bench.precommit(0, 3000, None))
    assert core.round == 7  # the same validator further ahead still counts once


class CountingApp(App):
    def __init__(self):
        super().__init__("counting")
        self.hashed = []

    def value_id(self, value):
        self.hashed.append(len(value))
        return super().value_id(value)


def test_a_byzantine_proposer_cannot_exceed_the_bounds_of_a_round():
    bench = Bench()
    app = CountingApp()
    core = bench.started(3, app=app, max_value_bytes=64, max_round_lookahead=4)
    # too large: dropped before the application even hashes it
    assert bench.feed(core, bench.proposal(0, b"ok:" + b"x" * 62)) == [] and app.hashed == []
    # many different proposals for one round: the first MAX_PROPOSALS_PER_ROUND are kept
    flood = [bench.proposal(0, b"ok:%d" % i) for i in range(40)]
    bench.feed(core, *flood)
    assert [m for m in core.messages() if isinstance(m, Proposal)] == flood[:MAX_PROPOSALS_PER_ROUND]
    # beyond the window nothing is stored at all, whatever is sent
    held = len(core.messages())
    ahead = [bench.proposal(4, b"ok:%d" % i) for i in range(5)] + [bench.proposal(8, V1), bench.proposal(400, V2)]
    votes = [bench.vote(0, t, r, V1) for t in (PREVOTE, PRECOMMIT) for r in (5, 6, 99, 10**6)]
    bench.feed(core, *ahead, *votes)
    stored_rounds = {m.round for m in core.messages()}
    assert stored_rounds == {0, 4} and len(core.messages()) == held + 4
    assert len(core._rounds) <= 2 and len(core._seen_round) <= 4
    # a value that has a quorum behind it is still accepted when the round is full
    wanted = bench.proposal(0, V3)
    bench.feed(core, *(bench.precommit(i, 0, V3) for i in (0, 1, 2)))
    (decision,) = decisions(bench.feed(core, wanted))
    assert decision.value == V3 and verify_commit(decision.commit, bench.validators, CHAIN)


def test_an_equivocating_voter_cannot_exceed_the_bounds_of_a_slot():
    """One validator, one slot, a hundred different votes: at most its first vote, plus one
    for each value that has first votes from more than f of the power, are kept."""
    bench = Bench(7)
    core = bench.started(6)
    values = [b"ok:%d" % i for i in range(100)]
    bench.feed(core, *(bench.prevote(0, 0, value) for value in values))
    assert len(core.messages()) == 1 and len(core.evidence) == 1
    # V1 and V2 get first votes from three validators each (f = 2): now validator 0's votes for them count
    bench.feed(core, *(bench.prevote(i, 0, V1) for i in (1, 2, 3)), *(bench.prevote(i, 0, V2) for i in (4, 5)))
    bench.feed(core, bench.proposal(0, V2))  # the core prevotes V2 itself: three first votes
    bench.feed(core, bench.prevote(0, 0, V1), bench.prevote(0, 0, V2), bench.prevote(0, 0, V3))
    mine = [m for m in core.messages() if isinstance(m, Vote) and m.validator == bench.pk(0)]
    assert sorted(m.value_id for m in mine) == sorted([vid(values[0]), vid(V1), vid(V2)])
    assert len(core.evidence) == 1  # one piece of evidence per validator and slot


def test_evidence_needs_two_real_signatures():
    """Nobody can make the core, or ``verify_evidence``, accuse a validator that signed once."""
    bench = Bench()
    core = bench.started(3)
    honest = bench.prevote(0, 0, V1)
    forged = Vote(PREVOTE, HEIGHT, 0, vid(V2), bench.pk(0), bytes(64))
    replayed = Vote(PREVOTE, HEIGHT, 0, vid(V2), bench.pk(0), honest.signature)
    other_height = bench.prevote(0, 0, V2, height=HEIGHT + 1)
    other_chain = bench.prevote(0, 0, V2, chain="other-chain")
    other_round = bench.prevote(0, 1, V2)
    other_type = bench.precommit(0, 0, V2)
    by_someone_else = bench.prevote(1, 0, V2)
    bench.feed(core, honest, forged, replayed, other_height, other_chain, other_round, other_type, by_someone_else, honest)
    assert core.evidence == ()
    for second in (forged, replayed, other_height, other_chain, other_round, other_type, by_someone_else, honest):
        for pair in ((honest, second), (second, honest)):
            evidence = DuplicateVoteEvidence(*pair)
            assert not verify_evidence(evidence, bench.validators, CHAIN), second
            assert not verify_evidence(DuplicateVoteEvidence.of(*pair), bench.validators, CHAIN), second
    # the same for proposals
    proposal = bench.proposal(0, V1)
    header = ProposalHeader.of(proposal, vid(V1))
    forged_header = ProposalHeader(HEIGHT, 0, vid(V2), -1, bench.pk(0), bytes(64))
    replayed_header = ProposalHeader(HEIGHT, 0, vid(V2), -1, bench.pk(0), proposal.signature)
    same_header = ProposalHeader.of(bench.proposal(0, V1), vid(V1))
    next_round = ProposalHeader.of(bench.proposal(4, V2), vid(V2))
    other_chain_header = ProposalHeader.of(bench.proposal(0, V2, chain="other-chain"), vid(V2))
    other_height_header = ProposalHeader.of(bench.proposal(0, V2, height=HEIGHT + 4), vid(V2))
    someone_else = ProposalHeader.of(bench.proposal(0, V2, signer=1), vid(V2))
    bench.feed(core, proposal, Proposal(HEIGHT, 0, V2, -1, bench.pk(0), bytes(64)), Proposal(HEIGHT, 0, V2, -1, bench.pk(0), proposal.signature), proposal)
    assert core.proposal_evidence == ()
    for second in (forged_header, replayed_header, same_header, next_round, other_chain_header, other_height_header, someone_else):
        for pair in ((header, second), (second, header)):
            assert not verify_evidence(DuplicateProposalEvidence(*pair), bench.validators, CHAIN), second
            assert not verify_evidence(DuplicateProposalEvidence.of(*pair), bench.validators, CHAIN), second


def test_the_commit_of_a_decision_verifies_even_when_equivocators_are_in_it():
    bench = Bench(7)
    core = bench.started(6)
    # validators 0 and 1 precommit nil first and V1 afterwards; 2, 3, 4 precommit V1
    bench.feed(core, bench.precommit(0, 0, None), bench.precommit(1, 0, None))
    bench.feed(core, *(bench.precommit(i, 0, V1) for i in (2, 3, 4)))
    bench.feed(core, bench.precommit(0, 0, V1), bench.precommit(1, 0, V1))
    (decision,) = decisions(bench.feed(core, bench.proposal(0, V1)))
    commit = decision.commit
    assert verify_commit(commit, bench.validators, CHAIN) and commit.block_hash == vid(V1)
    assert [sig.validator for sig in commit.signatures] == sorted(bench.pk(i) for i in range(5))
    assert len(core.evidence) == 2
    # ... and never contains a vote for anything else
    for sig in commit.signatures:
        assert Vote(PRECOMMIT, HEIGHT, 0, vid(V1), sig.validator, sig.signature) in core.messages()


# -- an application that raises -------------------------------------------------------------


@pytest.mark.parametrize("error", [ValidationError, EncodingError, CryptoError, ChainError, ConsensusError])
def test_an_application_that_raises_on_a_hostile_value_does_not_take_the_core_down(error):
    """Round 1 let these escape from on_proposal: one bad proposal could crash the caller."""

    class Strict(App):
        def value_id(self, value):
            if value.startswith(b"ok:boom-id"):
                raise error("cannot decode this block")
            return super().value_id(value)

        def validate_value(self, height, round_, value):
            if value.startswith(b"ok:boom-check"):
                raise error("this block breaks a rule")
            return super().validate_value(height, round_, value)

    bench = Bench()
    core = bench.started(3, app=Strict())
    # an id cannot be computed: the proposal is malformed, as if value_id had returned None
    assert bench.feed(core, bench.proposal(0, b"ok:boom-id", value_id=bytes(32))) == []
    assert core.messages() == ()
    # validation raises: the value is invalid, and the core prevotes nil [L22-26]
    assert one_vote(bench.feed(core, bench.proposal(0, b"ok:boom-check")), PREVOTE).value_id is None
    # ... and never locks or decides on it, whatever the others do
    actions = bench.feed(core, *(bench.prevote(i, 0, b"ok:boom-check") for i in (0, 1, 2)))
    actions += bench.feed(core, *(bench.precommit(i, 0, b"ok:boom-check") for i in (0, 1, 2)))
    assert decisions(actions) == [] and core.locked_round == -1 and core.decided is None
    assert all(vote.value_id is None for vote in sent(actions, Vote))


def test_an_unexpected_exception_from_the_application_is_not_swallowed():
    class Broken(App):
        def value_id(self, value):
            raise RuntimeError("a bug, not a verdict")

    bench = Bench()
    core = bench.started(3, app=Broken())
    with pytest.raises(RuntimeError):
        core.on_proposal(bench.proposal(0, V1))
    assert core.messages() == ()  # and nothing was stored on the way


# -- evidence against proposers -------------------------------------------------------------------


def test_two_proposals_for_one_round_are_evidence_against_the_proposer():
    bench = Bench()
    core = bench.started(3)
    first, second, third = bench.proposal(0, V1), bench.proposal(0, V2), bench.proposal(0, V3)
    assert bench.feed(core, first, first) and core.proposal_evidence == ()
    bench.feed(core, second, third, second)
    (evidence,) = core.proposal_evidence  # one per round, however many proposals follow
    assert evidence == DuplicateProposalEvidence.of(ProposalHeader.of(second, vid(V2)), ProposalHeader.of(first, vid(V1)))
    assert evidence.validator == bench.pk(0)
    assert verify_evidence(evidence, bench.validators, CHAIN)
    assert offence(evidence) == (KIND_DUPLICATE_PROPOSAL, bench.pk(0), HEIGHT, 0, PROPOSE)
    assert core.evidence == ()  # the existing property still holds votes only
    # an honest proposer that sends its proposal again and again is never accused
    bench.feed(core, bench.proposal(1, V1), bench.proposal(1, V1), bench.proposal(1, V1))
    assert len(core.proposal_evidence) == 1


def test_one_value_under_two_proof_of_lock_rounds_is_equivocation_too():
    """Round 1 dropped the second proposal as a duplicate.  It is a second signed statement."""
    bench = Bench()
    core = bench.started(3)
    enter_round(bench, core, 2, via=(0, 1))
    a, b = bench.proposal(2, V1, valid_round=0), bench.proposal(2, V1, valid_round=1)
    bench.feed(core, a, b, a, b)
    (evidence,) = core.proposal_evidence
    assert (evidence.proposal_a.valid_round, evidence.proposal_b.valid_round) == (0, 1)
    assert verify_evidence(evidence, bench.validators, CHAIN)
    assert [m for m in core.messages() if isinstance(m, Proposal)] == [a]  # the first one stays the proposal
    # a forged "second proposal" proves nothing and is not recorded
    core2 = bench.started(3)
    enter_round(bench, core2, 2, via=(0, 1))
    bench.feed(core2, a, Proposal(HEIGHT, 2, V1, 1, bench.pk(2), a.signature), Proposal(HEIGHT, 2, V1, 1, bench.pk(2), bytes(64)))
    assert core2.proposal_evidence == ()


def test_proposal_evidence_stands_alone():
    """It can be checked by anyone who has the validator set and the chain id: no values, no core."""
    bench = Bench()
    a = ProposalHeader.of(bench.proposal(1, V1), vid(V1))
    b = ProposalHeader.of(bench.proposal(1, V2, valid_round=0), vid(V2))
    evidence = DuplicateProposalEvidence.of(a, b)
    assert evidence == DuplicateProposalEvidence.of(b, a)  # one canonical form
    assert verify_evidence(evidence, bench.validators, CHAIN)
    assert not verify_evidence(evidence, bench.validators, "other-chain")
    assert not verify_evidence(DuplicateProposalEvidence(evidence.proposal_b, evidence.proposal_a), bench.validators, CHAIN)
    assert not verify_evidence(DuplicateProposalEvidence(a, a), bench.validators, CHAIN)
    strangers = ValidatorSet([Validator(SigningKey(bytes([50 + i]) * 32).public_key, 1) for i in range(4)])
    assert not verify_evidence(evidence, strangers, CHAIN)
    assert not verify_evidence(evidence, [bench.pk(i) for i in range(4)], CHAIN)  # not a ValidatorSet
    for junk in (None, "evidence", (a, b), a, evidence.to_obj()):
        assert not verify_evidence(junk, bench.validators, CHAIN)
    # hostile but well typed fields make it False, never an exception
    for field, bad in [("height", -1), ("round", 2**40), ("value_id", b"short"), ("valid_round", 1), ("proposer", b""), ("signature", b"")]:
        broken = ProposalHeader(**{**a.__dict__, field: bad})
        assert not proposal_header_well_formed(broken) and not verify_proposal_header(broken, CHAIN)
        assert not verify_evidence(DuplicateProposalEvidence(broken, b), bench.validators, CHAIN), field
        assert not verify_evidence(DuplicateProposalEvidence(b, broken), bench.validators, CHAIN), field
        with pytest.raises(ConsensusError):
            DuplicateProposalEvidence.of(broken, b)
    # ... and so do fields and members of the wrong type altogether
    for field, bad in [("height", "8"), ("round", None), ("value_id", None), ("valid_round", None), ("proposer", 5), ("signature", None)]:
        broken = ProposalHeader(**{**a.__dict__, field: bad})
        assert not verify_evidence(DuplicateProposalEvidence(broken, b), bench.validators, CHAIN), field
        assert not verify_evidence(DuplicateProposalEvidence(b, broken), bench.validators, CHAIN), field
    for junk in (None, 1, "header", a.to_obj(), bench.proposal(1, V1), bench.prevote(1, 1, V1)):
        assert not verify_evidence(DuplicateProposalEvidence(junk, b), bench.validators, CHAIN)
        assert not verify_evidence(DuplicateProposalEvidence(a, junk), bench.validators, CHAIN)
    for junk in (None, 1, "vote", bench.prevote(1, 1, V1).to_obj(), bench.proposal(1, V1), a):
        assert not verify_evidence(DuplicateVoteEvidence(junk, bench.prevote(1, 1, V1)), bench.validators, CHAIN)
        assert not verify_evidence(DuplicateVoteEvidence(bench.prevote(1, 1, None), junk), bench.validators, CHAIN)


def tampered(obj, path, value):
    """A deep copy of ``obj`` with the item at ``path`` replaced."""
    copy = canonical_loads(canonical_bytes(obj))
    target = copy
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return copy


def flip(text):
    return ("1" if text[0] == "0" else "0") + text[1:]


def test_both_kinds_of_evidence_round_trip_and_every_field_is_protected():
    bench = Bench()
    proposals = DuplicateProposalEvidence.of(
        ProposalHeader.of(bench.proposal(5, V1, valid_round=3), vid(V1)), ProposalHeader.of(bench.proposal(5, V2), vid(V2))
    )
    votes = DuplicateVoteEvidence.of(bench.precommit(2, 4, V1), bench.precommit(2, 4, None))
    for evidence, kind, parts in [
        (proposals, KIND_DUPLICATE_PROPOSAL, ("proposal_a", "proposal_b")),
        (votes, KIND_DUPLICATE_VOTE, ("vote_a", "vote_b")),
    ]:
        obj = evidence_to_obj(evidence)
        assert set(obj) == {"evidence", "kind"} and obj["kind"] == kind and set(obj["evidence"]) == set(parts)
        assert evidence_from_obj(canonical_loads(canonical_bytes(obj))) == evidence
        assert type(evidence).from_obj(evidence.to_obj()) == evidence
        assert verify_evidence(evidence_from_obj(obj), bench.validators, CHAIN)
        # change any one field of either message: it no longer decodes, or it no longer verifies
        for part in parts:
            for field, value in obj["evidence"][part].items():
                if isinstance(value, str) and field != "type":
                    changes = [flip(value), value[:-2], value + "00", value.upper() if value != value.upper() else "zz", 7]
                elif field == "type":
                    changes = [PREVOTE, "proposal", 1]
                elif value is None:
                    changes = ["00" * 32, 0]
                else:
                    changes = [value + 1, value - 1, -5, str(value), True, None, float(value)]
                for change in changes:
                    broken = tampered(obj, ("evidence", part, field), change)
                    try:
                        decoded = evidence_from_obj(broken)
                    except ConsensusError:
                        continue
                    assert not verify_evidence(decoded, bench.validators, CHAIN), (part, field, change)
            # a missing or an extra field
            fields = obj["evidence"][part]
            for broken_fields in ({**fields, "extra": 1}, {k: v for k, v in fields.items() if k != "round"}):
                with pytest.raises(ConsensusError):
                    evidence_from_obj(tampered(obj, ("evidence", part), broken_fields))
        # the wrapper is strict too
        for broken in (
            {**obj, "extra": 1},
            {"kind": kind},
            {"evidence": obj["evidence"]},
            {**obj, "kind": "duplicate"},
            {**obj, "kind": 1},
            {**obj, "kind": KIND_DUPLICATE_VOTE if kind == KIND_DUPLICATE_PROPOSAL else KIND_DUPLICATE_PROPOSAL},
            {**obj, "evidence": [obj["evidence"]]},
            {**obj, "evidence": {**obj["evidence"], "third": obj["evidence"][parts[0]]}},
            [obj],
            None,
        ):
            with pytest.raises(ConsensusError):
                evidence_from_obj(broken)
    assert offence(votes) == (KIND_DUPLICATE_VOTE, bench.pk(2), HEIGHT, 4, PRECOMMIT)
    assert offence(proposals) == (KIND_DUPLICATE_PROPOSAL, bench.pk(1), HEIGHT, 5, PROPOSE)
    for junk in (None, "x", votes.to_obj()):
        with pytest.raises(ConsensusError):
            offence(junk)
        with pytest.raises(ConsensusError):
            evidence_to_obj(junk)


def test_proposal_headers_are_strict_and_carry_the_proposal_signature():
    bench = Bench()
    proposal = bench.proposal(5, V1, valid_round=3)
    header = ProposalHeader.of(proposal, vid(V1))
    assert verify_proposal_header(header, CHAIN) and not verify_proposal_header(header, "other-chain")
    assert header.with_value(V1) == proposal and verify_proposal(header.with_value(V1), CHAIN, vid(V1))
    assert not verify_proposal(header.with_value(V2), CHAIN, vid(V2))  # the signature covers the value's id
    assert ProposalHeader.from_obj(canonical_loads(canonical_bytes(header.to_obj()))) == header
    assert set(header.to_obj()) == {"height", "proposer", "round", "signature", "valid_round", "value_id"}
    for bad in (
        None,
        [],
        {**header.to_obj(), "value": "00"},
        {k: v for k, v in header.to_obj().items() if k != "valid_round"},
        {**header.to_obj(), "round": True},
        {**header.to_obj(), "round": "5"},
        {**header.to_obj(), "valid_round": 5},  # must be before the round
        {**header.to_obj(), "valid_round": -2},
        {**header.to_obj(), "height": -1},
        {**header.to_obj(), "value_id": "00"},
        {**header.to_obj(), "value_id": header.to_obj()["value_id"].upper()},
        {**header.to_obj(), "proposer": "00" * 31},
        {**header.to_obj(), "signature": "00" * 63},
        {**header.to_obj(), "signature": 5},
    ):
        with pytest.raises(ConsensusError):
            ProposalHeader.from_obj(bad)
    with pytest.raises(ConsensusError):
        ProposalHeader.of(proposal, b"short")
    for junk in (None, proposal, header.to_obj()):
        assert not verify_proposal_header(junk, CHAIN) and not proposal_header_well_formed(junk)


# -- bounded state behind the current round ---------------------------------------------------


def stored(core, round_):
    out = []
    for message in core.messages():
        if message.round == round_:
            kind = "proposal" if isinstance(message, Proposal) else message.type
            value = message.value if isinstance(message, Proposal) else message.value_id
            who = message.proposer if isinstance(message, Proposal) else message.validator
            out.append((kind, who, value))
    return out


def fill_round_zero(bench, core):
    bench.feed(
        core,
        bench.proposal(0, V1),
        bench.proposal(0, V2),
        bench.prevote(0, 0, V1),
        bench.prevote(1, 0, None),
        bench.prevote(2, 0, None),  # (with the core's own prevote for V1: no quorum for anything)
        bench.precommit(0, 0, V1),
        bench.precommit(1, 0, None),
        bench.precommit(2, 0, V2),
    )


def test_without_the_option_nothing_is_ever_dropped():
    bench = Bench()
    core = bench.started(3)
    fill_round_zero(bench, core)
    before = core.messages()
    assert len(before) == 9 and core.locked_round == -1  # with the core's own prevote for V1
    bench.feed(core, bench.precommit(0, 40, None), bench.precommit(1, 40, None))
    assert core.round == 40 and core.messages()[:9] == before


def test_what_is_kept_of_a_round_that_is_far_behind():
    """Exactly: precommits for values.  Not nil votes, not prevotes that prove nothing in use,
    not proposals that at most f of the power precommitted."""
    bench = Bench()
    core = bench.started(3, max_round_lookbehind=2)
    fill_round_zero(bench, core)
    bench.feed(core, bench.precommit(0, 2, None), bench.precommit(1, 2, None))
    assert core.round == 2 and len(stored(core, 0)) == 9  # two rounds behind is not far behind
    bench.feed(core, bench.precommit(0, 3, None), bench.precommit(1, 3, None))
    assert core.round == 3
    assert sorted(stored(core, 0)) == sorted([(PRECOMMIT, bench.pk(0), vid(V1)), (PRECOMMIT, bench.pk(2), vid(V2))])
    # rounds 2 and 3 keep everything, nil votes included
    assert stored(core, 2) == [(PRECOMMIT, bench.pk(i), None) for i in (0, 1)]
    # the boundary: round 1 is exactly two behind round 3 and still takes anything
    bench.feed(core, bench.prevote(0, 1, None))
    assert stored(core, 1) == [(PREVOTE, bench.pk(0), None)]
    bench.feed(core, bench.precommit(0, 4, None), bench.precommit(1, 4, None))
    assert core.round == 4 and stored(core, 1) == []  # ... until it is three behind


def test_a_round_with_nothing_worth_keeping_disappears():
    bench = Bench()
    core = bench.started(3, max_round_lookbehind=2)
    for round_ in range(1, 7):
        bench.feed(core, bench.prevote(0, round_ - 1, None), bench.precommit(0, round_, None), bench.precommit(1, round_, None))
    assert core.round == 6 and sorted(core._rounds) == [4, 5, 6]
    plain = bench.started(3)
    for round_ in range(1, 7):
        bench.feed(plain, bench.prevote(0, round_ - 1, None), bench.precommit(0, round_, None), bench.precommit(1, round_, None))
    assert sorted(plain._rounds) == list(range(7))


def test_what_is_refused_for_a_round_that_is_far_behind(monkeypatch):
    bench = Bench()
    app = CountingApp()
    core = bench.started(3, app=app, max_round_lookbehind=2)
    fill_round_zero(bench, core)
    bench.feed(core, bench.precommit(0, 5, None), bench.precommit(1, 5, None))
    kept = stored(core, 0)
    assert len(kept) == 2
    checked = []
    real_vote, real_proposal = core_module.verify_vote, core_module.verify_proposal
    monkeypatch.setattr(core_module, "verify_vote", lambda vote, chain: checked.append(vote) or real_vote(vote, chain))
    monkeypatch.setattr(
        core_module, "verify_proposal", lambda proposal, *rest: checked.append(proposal) or real_proposal(proposal, *rest)
    )
    app.hashed.clear()
    votes = [
        bench.prevote(1, 0, V1),  # a prevote that proves nothing anyone refers to
        bench.prevote(2, 0, None),
        bench.precommit(1, 0, None),  # nil
        bench.prevote(0, 1, V1),
        bench.proposal(1, V1),  # a proposal for a round in which no value has a precommit
    ]
    assert bench.feed(core, *votes) == []
    assert checked == [] and app.hashed == []  # refused before any signature check or hashing
    proposals = [
        bench.proposal(0, V2),  # one precommit behind it: not more than f
        bench.proposal(0, V3),  # none
    ]
    assert bench.feed(core, *proposals) == []
    assert checked == [] and app.hashed == [len(V2), len(V3)]  # hashed to learn which value it is; no more
    assert stored(core, 0) == kept and stored(core, 1) == []
    # a precommit for a value is still taken, in any round, however old
    bench.feed(core, bench.precommit(1, 0, V1), bench.precommit(0, 1, V3))
    assert len(checked) == 2
    assert (PRECOMMIT, bench.pk(1), vid(V1)) in stored(core, 0) and stored(core, 1) == [(PRECOMMIT, bench.pk(0), vid(V3))]


def test_a_commit_can_still_complete_in_a_round_that_was_pruned():
    """Nothing that a decision needs is dropped: the precommits stay, and the proposal is
    taken again as soon as more than f of the power has precommitted its value."""
    bench = Bench()
    core = bench.started(3, max_round_lookbehind=2)
    fill_round_zero(bench, core)
    bench.feed(core, bench.precommit(0, 5, None), bench.precommit(1, 5, None))
    assert bench.feed(core, bench.proposal(0, V1)) == []  # one precommit (= f) behind V1: not yet
    assert bench.feed(core, bench.precommit(1, 0, V1)) == []  # two: more than f
    assert bench.feed(core, bench.proposal(0, V2)) == []  # V2 still has one
    assert ("proposal", bench.pk(0), V2) not in stored(core, 0)
    bench.feed(core, bench.proposal(0, V1))
    assert ("proposal", bench.pk(0), V1) in stored(core, 0)
    (decision,) = decisions(bench.feed(core, bench.precommit(2, 0, V1)))  # (2 equivocates; V1 has first votes above f)
    assert (decision.round, decision.value) == (0, V1)
    assert verify_commit(decision.commit, bench.validators, CHAIN)
    # the same messages in the other order: proposal last
    core = bench.started(3, max_round_lookbehind=2)
    bench.feed(core, bench.precommit(0, 9, None), bench.precommit(1, 9, None))
    assert bench.feed(core, bench.proposal(0, V1), *(bench.precommit(i, 0, V1) for i in (0, 1, 2))) == []
    (decision,) = decisions(bench.feed(core, bench.proposal(0, V1)))
    assert (decision.round, decision.value) == (0, V1)
    # and a proposal that was held when its round fell behind stays if more than f precommitted it
    core = bench.started(3, max_round_lookbehind=2)
    bench.feed(core, bench.proposal(0, V1), bench.proposal(0, V2), bench.precommit(0, 0, V1), bench.precommit(1, 0, V1))
    bench.feed(core, bench.precommit(2, 0, V2), bench.precommit(0, 9, None), bench.precommit(1, 9, None))
    assert core.round == 9 and core.locked_round == -1
    assert [value for kind, _, value in stored(core, 0) if kind == "proposal"] == [V1]
    (decision,) = decisions(bench.feed(core, bench.precommit(3, 0, V1, height=HEIGHT + 1), bench.precommit(2, 0, V1)))
    assert (decision.round, decision.value) == (0, V1)


def test_the_proof_of_the_own_lock_is_never_dropped():
    bench = Bench()
    core = bench.started(3, max_round_lookbehind=1)
    lock(bench, core, 0, V1, voters=(0, 1))
    bench.feed(core, bench.prevote(2, 0, None), bench.precommit(2, 0, None))
    bench.feed(core, bench.precommit(0, 6, None), bench.precommit(1, 6, None))
    assert (core.round, core.locked_round, core.valid_round) == (6, 0, 0)
    assert sorted(stored(core, 0), key=repr) == sorted(
        [("proposal", bench.pk(0), V1), (PRECOMMIT, bench.pk(3), vid(V1))]
        + [(PREVOTE, bench.pk(i), vid(V1)) for i in (0, 1, 3)],
        key=repr,
    )
    # so when its turn comes it can propose the value again and the others can check the proof
    actions = bench.feed(core, bench.precommit(0, 7, None), bench.precommit(1, 7, None))
    (proposal,) = sent(actions, Proposal)
    assert (proposal.round, proposal.value, proposal.valid_round) == (7, V1, 0)
    other = bench.started(2, max_round_lookbehind=1)
    bench.feed(other, bench.precommit(0, 7, None), bench.precommit(1, 7, None))
    proof = [m for m in core.messages() if isinstance(m, Vote) and (m.type, m.round) == (PREVOTE, 0)]
    # the other validator pruned round 0 long ago, but takes the prevotes back once a proposal refers to them
    assert bench.feed(other, *proof) == [] and stored(other, 0) == []
    assert bench.feed(other, proposal) == []
    assert one_vote(bench.feed(other, *proof), PREVOTE).value_id == vid(V1)
    assert len(stored(other, 0)) == 3


def test_the_proofs_of_the_lock_and_of_the_valid_value_are_both_kept_when_they_differ():
    """Locked on V1 in round 1; in round 2 the quorum for V2 comes after the nil precommit, so
    V2 becomes the valid value and the lock stays [L36-43].  Both quorums are proofs in use."""
    bench = Bench()
    core = bench.started(3, max_round_lookbehind=1)
    enter_round(bench, core, 1, via=(0, 1))
    lock(bench, core, 1, V1, voters=(0, 1))
    enter_round(bench, core, 2, via=(0, 1))
    assert one_vote(bench.feed(core, bench.proposal(2, V2)), PREVOTE).value_id is None
    actions = bench.feed(core, bench.prevote(0, 2, V2), bench.prevote(1, 2, V2), prevote_timeout(2))
    assert one_vote(actions, PRECOMMIT).value_id is None
    bench.feed(core, bench.prevote(2, 2, V2), bench.prevote(2, 1, None))
    assert (core.locked_round, core.locked_value, core.valid_round, core.valid_value) == (1, V1, 2, V2)
    bench.feed(core, bench.precommit(0, 8, None), bench.precommit(1, 8, None))
    assert core.round == 8
    assert sorted(stored(core, 1), key=repr) == sorted(
        [("proposal", bench.pk(1), V1), (PRECOMMIT, bench.pk(3), vid(V1))]
        + [(PREVOTE, bench.pk(i), vid(V1)) for i in (0, 1, 3)],
        key=repr,
    )
    assert sorted(stored(core, 2), key=repr) == sorted(
        [("proposal", bench.pk(2), V2)] + [(PREVOTE, bench.pk(i), vid(V2)) for i in (0, 1, 2)], key=repr
    )


def test_a_proof_that_a_held_proposal_refers_to_is_kept_until_the_proposal_goes():
    bench = Bench()
    # held when the round falls behind: the prevotes for the value the proposal names, no others
    core = bench.started(3, max_round_lookbehind=2)
    bench.feed(core, bench.prevote(0, 1, V2), bench.prevote(1, 1, V2), bench.prevote(2, 1, V3))
    bench.feed(core, bench.precommit(0, 2, None), bench.precommit(1, 2, None), bench.proposal(4, V2, valid_round=1))
    assert core.round == 2 and len(stored(core, 1)) == 3
    bench.feed(core, bench.precommit(0, 4, None), bench.precommit(1, 4, None))
    assert core.round == 4 and stored(core, 1) == [(PREVOTE, bench.pk(i), vid(V2)) for i in (0, 1)]
    # arriving after the round fell behind: the same
    core = bench.started(3, max_round_lookbehind=2)
    bench.feed(core, bench.prevote(0, 1, V2), bench.prevote(1, 1, V2), bench.prevote(2, 1, V3))
    bench.feed(core, bench.precommit(0, 5, None), bench.precommit(1, 5, None))
    assert core.round == 5 and stored(core, 1) == []  # nothing refers to round 1: dropped
    bench.feed(core, bench.proposal(6, V2, valid_round=1))  # a proposal for the next round names (1, V2)
    bench.feed(core, bench.prevote(2, 1, V3), *(bench.prevote(i, 1, V2) for i in (0, 1, 2)))
    assert stored(core, 1) == [(PREVOTE, bench.pk(i), vid(V2)) for i in (0, 1, 2)]  # V2's are taken, V3's is not
    actions = bench.feed(core, bench.precommit(0, 6, None), bench.precommit(1, 6, None))
    assert one_vote(actions, PREVOTE).value_id == vid(V2)  # [L28] with a proof from a pruned round
    assert len(stored(core, 1)) == 3
    bench.feed(core, bench.precommit(0, 8, None), bench.precommit(1, 8, None))
    assert len(stored(core, 1)) == 3  # round 6 is two behind round 8: its proposal is still held
    bench.feed(core, bench.precommit(0, 9, None), bench.precommit(1, 9, None))
    assert stored(core, 1) == [] and stored(core, 6) == []  # the proposal is gone, and its proof with it


def flood_past_rounds(bench, core, rounds):
    """Validators 0 and 1 are Byzantine (well, one more than f: only to move the core along).
    In every round they once proposed in, they send four large proposals and votes for everything."""
    sent_bytes = 0
    for round_ in range(rounds):
        bench.feed(core, bench.precommit(0, round_, None), bench.precommit(1, round_, None))
        for past in range(round_ + 1):
            if past % 4 in (0, 1):
                for copy in range(MAX_PROPOSALS_PER_ROUND):
                    value = b"ok:%d:%d:" % (past, copy) + b"x" * 2000
                    bench.feed(core, bench.proposal(past, value))
                    sent_bytes += len(value)
            for index in (0, 1):
                bench.feed(core, bench.prevote(index, past, None), bench.prevote(index, past, V1), bench.precommit(index, past, V2))
    return sent_bytes


def size_of(core):
    return sum(len(m.value) if isinstance(m, Proposal) else 200 for m in core.messages())


def test_finding_state_grows_with_the_round_number_unless_pruning_is_on():
    """The finding: per round the state is bounded, but a round that is over stays in memory
    for the rest of the height, and whoever proposed in it can fill it later.  Without
    ``max_round_lookbehind`` that is still so (the default must not change); with it, what a
    past round can hold no longer depends on what the proposer sends."""
    bench = Bench()
    rounds = 12
    unbounded = bench.started(3)
    flood_past_rounds(bench, unbounded, rounds)
    bounded = bench.started(3, max_round_lookbehind=2)
    flood_past_rounds(bench, bounded, rounds)
    assert size_of(unbounded) > rounds // 2 * MAX_PROPOSALS_PER_ROUND * 2000  # every proposal of every round
    near = rounds - 3  # the current round is ``rounds - 1``; it and the two before it are kept whole
    recent = sum(len(m.value) if isinstance(m, Proposal) else 200 for m in bounded.messages() if m.round >= near)
    old = [m for m in bounded.messages() if m.round < near]
    assert all(isinstance(m, Vote) and m.type == PRECOMMIT and m.value_id is not None for m in old)
    assert 0 < len(old) <= 2 * near  # one precommit for a value per validator and round, and nothing else
    assert size_of(bounded) == recent + 200 * len(old) < size_of(unbounded) / 4
    # twice as many rounds: the part that the flood controls did not grow
    longer = bench.started(3, max_round_lookbehind=2)
    flood_past_rounds(bench, longer, 2 * rounds)
    recent_longer = sum(
        len(m.value) if isinstance(m, Proposal) else 200 for m in longer.messages() if m.round >= 2 * rounds - 3
    )
    assert recent_longer <= recent + 2000 * MAX_PROPOSALS_PER_ROUND


def test_evidence_is_capped_per_validator_when_pruning_is_on():
    bench = Bench()
    capped = bench.started(3, max_round_lookbehind=2)
    plain_core = bench.started(3)
    for core in (capped, plain_core):
        for round_ in range(12):
            bench.feed(core, bench.precommit(1, round_, None), bench.precommit(2, round_, None))
            bench.feed(core, bench.prevote(0, round_, V1), bench.prevote(0, round_, V2))
            if round_ % 4 == 0:
                bench.feed(core, bench.proposal(round_, V1), bench.proposal(round_, V2))
    assert len(plain_core.evidence) == 12 and len(plain_core.proposal_evidence) == 3
    assert len(capped.evidence) + len(capped.proposal_evidence) == MAX_EVIDENCE_PER_VALIDATOR
    assert {e.validator for e in capped.evidence} == {bench.pk(0)}
    # another validator's evidence still has room
    bench.feed(capped, bench.prevote(1, 11, V1), bench.prevote(1, 11, V2))
    assert {e.validator for e in capped.evidence} == {bench.pk(0), bench.pk(1)}


def test_finding_the_sign_guard_wrote_through_a_link_at_its_temporary_name(tmp_path):
    """The guard writes ``<path>.tmp`` and renames it.  It used to follow a symbolic link at
    that name: the record went into whatever file the link named, and the link then became
    the guard file.  Now the write fails, and a signature that cannot be recorded is not given."""
    victim = tmp_path / "victim"
    victim.write_bytes(b"something else entirely")
    path = tmp_path / "guard.json"
    os.symlink(victim, str(path) + ".tmp")
    guard = SignGuard(path)
    with pytest.raises(StorageError):
        guard.authorize(HEIGHT, 0, PREVOTE, b"\x01" * 32)
    assert victim.read_bytes() == b"something else entirely"
    assert guard.last is None and not path.exists()
    assert not os.path.lexists(str(path) + ".tmp")  # the link itself was cleared away, not followed
    # the same with a core on top: the signature that could not be recorded is not given
    os.symlink(victim, str(path) + ".tmp")
    bench = Bench()
    core = bench.core(3, sign_guard=guard)
    core.start()
    assert sent(bench.feed(core, bench.proposal(0, V1))) == []
    assert victim.read_bytes() == b"something else entirely" and guard.last is None
    # an ordinary file left over from a crash is simply replaced, as before
    (tmp_path / "guard.json.tmp").write_bytes(b"left over from a crash")
    assert guard.authorize(HEIGHT, 0, PREVOTE, b"\x01" * 32)
    assert SignGuard(path).last == guard.last and not os.path.islink(path)


def test_the_public_surface_of_round_one_is_unchanged():
    """Another worker builds on this.  The constructor still takes exactly what it took, in
    keyword form, and the new arguments default to the old behaviour."""
    import inspect

    parameters = inspect.signature(ConsensusCore.__init__).parameters
    assert list(parameters)[:10] == [
        "self", "chain_id", "height", "validators", "key", "app", "sign_guard", "timeouts",
        "max_value_bytes", "max_round_lookahead",
    ]  # fmt: skip
    assert list(parameters)[10:] == ["wal", "max_round_lookbehind"]
    assert parameters["wal"].default is None and parameters["max_round_lookbehind"].default is None
    assert all(p.kind is inspect.Parameter.KEYWORD_ONLY for name, p in parameters.items() if name != "self")
    for name in ("start", "on_proposal", "on_vote", "on_timeout", "messages"):
        assert callable(getattr(ConsensusCore, name))
    for name in ("decided", "evidence", "round", "step", "height", "locked_round", "locked_value", "valid_round", "valid_value"):
        assert isinstance(getattr(ConsensusCore, name), property)
    from medivote.chain import consensus

    for name in ("ConsensusCore", "SignGuard", "TimeoutConfig", "Timeout", "Broadcast", "ScheduleTimeout", "Decide",
                 "Decision", "DuplicateVoteEvidence", "verify_evidence", "Proposal", "Vote"):
        assert hasattr(consensus, name), name
    assert DuplicateVoteEvidence.of(Bench().prevote(0, 0, V1), Bench().prevote(0, 0, None)).to_obj().keys() == {"vote_a", "vote_b"}
    assert os.path.basename(inspect.getsourcefile(WriteAheadLog)) == "wal.py"
