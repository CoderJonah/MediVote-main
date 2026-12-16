"""Agreement, validity and termination of the consensus core over a simulated
network with delays, loss, duplication, partitions, crashes and Byzantine
validators.  Each property is checked over many seeds; a longer randomized
run is marked slow.
"""

import os
import random

import pytest

from medivote.chain.commit import PRECOMMIT, PREVOTE, verify_commit
from medivote.chain.consensus import core as core_module
from medivote.chain.consensus.core import ConsensusCore
from medivote.chain.consensus.evidence import verify_evidence
from medivote.chain.consensus.messages import Proposal, Vote
from medivote.chain.consensus.sim import (
    Adversary,
    Coalition,
    EquivocatingProposer,
    EquivocatingVoter,
    InvalidProposer,
    InvalidVoter,
    NetworkConfig,
    Partition,
    RandomAdversary,
    Silent,
    Simulation,
)

SEEDS = range(10)
LONG = 120_000  # virtual milliseconds: far more than any run below needs once the network is stable

ADVERSARIES = {
    "silent": lambda coalition: Silent(),
    "equivocating-proposer": lambda coalition: EquivocatingProposer(coalition),
    "equivocating-voter": lambda coalition: EquivocatingVoter(coalition),
    "invalid-voter": lambda coalition: InvalidVoter(),
    "invalid-proposer": lambda coalition: InvalidProposer(),
    "fuzzer": lambda coalition: RandomAdversary(),
}


def first_proposers(sim, count):
    """The validators that propose the first rounds: the worst ones to lose."""
    out, round_ = [], 0
    while len(out) < count:
        index = sim.proposer_index(round_)
        if index not in out:
            out.append(index)
        round_ += 1
    return out


def corrupt(sim, kinds, coalition=None):
    """Make the first proposers Byzantine, one adversary kind each."""
    coalition = coalition or Coalition()
    for index, kind in zip(first_proposers(sim, len(kinds)), kinds):
        sim.corrupt(index, ADVERSARIES[kind](coalition))
    assert sim.power_of(sorted(sim.byzantine)) <= sim.validators.max_faulty_power
    return sim


def assert_safe(sim):
    """Everything that must hold at every moment of every run with at most f faulty."""
    assert sim.agreement(), f"fork: {sim.decision_log}"
    assert sim.commits_verify()
    assert sim.validity()
    for decision in sim.decisions().values():
        assert decision.value.startswith(b"blk:ok:")
    assert sim.double_signs() == []
    assert sim.evidence_against() <= set(sim.byzantine)
    for node in sim.nodes:
        if node.core is not None:
            for evidence in node.core.evidence:
                assert verify_evidence(evidence, sim.validators, sim.chain_id)


def assert_live(sim):
    assert sim.all_decided(), (
        f"undecided at {sim.now} ms: rounds {[n.core.round for n in sim.nodes if n.core is not None]}"
    )
    assert set(sim.decisions()) == set(sim.honest)


def harsh(stable_at_ms=2000, partitions=()):
    """Loss, duplication and long delays until ``stable_at_ms``."""
    return NetworkConfig(
        stable_at_ms=stable_at_ms,
        chaos_max_delay_ms=400,
        drop_permille=200,
        duplicate_permille=100,
        partitions=tuple(partitions),
    )


def split_honest(sim, seed, start_ms=0, heal_ms=1500):
    """Partition the honest validators into two halves; Byzantine ones talk to both sides."""
    honest = sim.honest
    random.Random(seed).shuffle(honest)
    half = len(honest) // 2
    return Partition((frozenset(honest[:half]), frozenset(honest[half:])), start_ms, heal_ms)


# -- no faults ---------------------------------------------------------------------


@pytest.mark.parametrize("n", [1, 4, 7])
def test_honest_validators_on_a_good_network_decide_in_round_zero(n):
    for seed in SEEDS:
        sim = Simulation(n, seed=seed).run(LONG)
        assert_safe(sim)
        assert_live(sim)
        assert {d.round for d in sim.decisions().values()} == {0}
        assert sim.now < 200  # three message delays, no timeout needed
        for decision in sim.decisions().values():
            assert decision.height == sim.height
            assert verify_commit(decision.commit, sim.validators, sim.chain_id)


def test_runs_are_reproducible():
    def run(seed):
        sim = corrupt(Simulation(7, seed=seed), ["fuzzer", "equivocating-voter"])
        sim.network = harsh(partitions=[split_honest(sim, seed)])
        return sim.run(LONG).fingerprint()

    assert run(3) == run(3)
    assert run(4) == run(4)
    assert len({run(seed) for seed in range(4)}) == 4  # and the seed matters


@pytest.mark.parametrize("n", [4, 7])
def test_lossy_slow_network_without_faults(n):
    for seed in SEEDS:
        sim = Simulation(n, seed=seed, network=harsh()).run(LONG)
        assert_safe(sim)
        assert_live(sim)
        assert sim.stats["dropped"] > 0 and sim.stats["duplicated"] > 0


# -- agreement, validity and termination with up to f Byzantine validators ---------------


@pytest.mark.parametrize("kind", sorted(ADVERSARIES))
def test_four_validators_one_byzantine(kind):
    for seed in SEEDS:
        sim = corrupt(Simulation(4, seed=seed), [kind]).run(LONG)
        assert_safe(sim)
        assert_live(sim)


@pytest.mark.parametrize("kind", sorted(ADVERSARIES))
def test_four_validators_one_byzantine_on_a_harsh_partitioned_network(kind):
    for seed in SEEDS:
        sim = corrupt(Simulation(4, seed=seed), [kind])
        sim.network = harsh(partitions=[split_honest(sim, seed)])
        sim.run(sim.network.stable_at_ms)  # safety must hold before the network stabilises ...
        assert_safe(sim)
        sim.run(LONG)  # ... and everyone decides once it has
        assert_safe(sim)
        assert_live(sim)


SEVEN = [
    ("silent", "silent"),
    ("equivocating-proposer", "equivocating-voter"),
    ("equivocating-proposer", "equivocating-proposer"),
    ("equivocating-voter", "invalid-voter"),
    ("invalid-proposer", "invalid-voter"),
    ("invalid-proposer", "equivocating-proposer"),
    ("fuzzer", "fuzzer"),
    ("fuzzer", "silent"),
]


@pytest.mark.parametrize("kinds", SEVEN, ids=lambda kinds: "+".join(kinds))
def test_seven_validators_two_byzantine(kinds):
    for seed in range(5):
        sim = corrupt(Simulation(7, seed=seed), kinds)
        if seed % 2:
            sim.network = harsh(partitions=[split_honest(sim, seed)])
            sim.run(sim.network.stable_at_ms)
            assert_safe(sim)
        sim.run(LONG)
        assert_safe(sim)
        assert_live(sim)


def test_single_validator_chain():
    for seed in SEEDS:
        sim = Simulation(1, seed=seed, network=harsh()).run(LONG)
        assert_safe(sim)
        assert_live(sim)
        assert len(sim.decisions()[0].commit.signatures) == 1


# -- termination when rounds have to advance ----------------------------------------------


@pytest.mark.parametrize("n,silent", [(4, 1), (7, 2)])
def test_termination_when_the_first_proposers_are_silent(n, silent):
    for seed in SEEDS:
        sim = corrupt(Simulation(n, seed=seed), ["silent"] * silent).run(LONG)
        assert_safe(sim)
        assert_live(sim)
        # the first `silent` rounds had no proposal, so the decision came in a later round
        assert min(d.round for d in sim.decisions().values()) >= silent


def test_termination_with_crashed_validators():
    """Crash faults (never restarting) within the bound: the rest still decides."""
    for seed in SEEDS:
        sim = Simulation(7, seed=seed)
        for index in first_proposers(sim, 2):
            sim.schedule_crash(index, seed)  # within the first few milliseconds
        sim.run(LONG)
        assert_safe(sim)
        assert sim.all_decided() and len(sim.decisions()) >= 5


def test_no_decision_without_a_quorum_and_recovery_after_the_partition_heals():
    for seed in SEEDS:
        sim = Simulation(4, seed=seed)
        sim.network = NetworkConfig(stable_at_ms=3000, partitions=(split_honest(sim, seed, 0, 3000),))
        sim.run(2999)
        assert sim.decisions() == {}  # two against two: neither side has a quorum
        assert_safe(sim)
        sim.run(LONG)
        assert_safe(sim)
        assert_live(sim)


def test_a_minority_cut_off_does_not_stop_the_majority_and_catches_up():
    for seed in SEEDS:
        sim = Simulation(7, seed=seed)
        cut = frozenset(first_proposers(sim, 2))  # two honest validators, isolated
        rest = frozenset(sim.honest) - cut
        sim.network = NetworkConfig(stable_at_ms=5000, partitions=(Partition((cut, rest), 0, 5000),))
        sim.run(4999)
        assert set(sim.decisions()) == set(rest)  # five of seven carry on
        assert_safe(sim)
        sim.run(LONG)
        assert_safe(sim)
        assert_live(sim)  # the two that were cut off decide the same value afterwards


def test_a_validator_that_joins_late_decides_from_what_the_others_hold():
    for seed in SEEDS:
        sim = Simulation(4, seed=seed)
        late = sim.proposer_index(1)
        sim.schedule_crash(late, 0)
        sim.schedule_restart(late, 2000)  # long after the others have decided
        sim.run(1999)
        assert set(sim.decisions()) == set(sim.honest) - {late}
        sim.run(LONG)
        assert_safe(sim)
        assert_live(sim)
        assert verify_commit(sim.decisions()[late].commit, sim.validators, sim.chain_id)


# -- voting power ---------------------------------------------------------------------------


def test_weighted_validators_tolerate_faulty_power_up_to_the_bound():
    # powers 3,1,1,1,1: total 7, quorum 5, fault bound 2
    for seed in SEEDS:
        sim = Simulation(5, seed=seed, powers=[3, 1, 1, 1, 1])
        coalition = Coalition()
        sim.corrupt(1, EquivocatingProposer(coalition))
        sim.corrupt(2, EquivocatingVoter(coalition))
        assert sim.power_of([1, 2]) == sim.validators.max_faulty_power == 2
        sim.run(LONG)
        assert_safe(sim)
        assert_live(sim)


def test_one_heavy_byzantine_validator_above_the_bound_can_fork():
    """One head, but power 3 of 7: more than the bound of 2.  Counting heads would call this safe."""
    forks = 0
    for seed in SEEDS:
        sim = Simulation(5, seed=seed, powers=[3, 1, 1, 1, 1], height=seed)  # vary the proposer
        sim.corrupt(0, EquivocatingProposer())
        sim.run(5000)
        forks += not sim.agreement()
    assert forks > 0


# -- more than f Byzantine validators: the tests can see a fork ---------------------------------


@pytest.mark.parametrize("n,faulty", [(4, 2), (7, 3)])
def test_more_than_f_byzantine_validators_can_break_agreement(n, faulty):
    for seed in SEEDS:
        sim = Simulation(n, seed=seed)
        coalition = Coalition()
        proposer, *others = first_proposers(sim, faulty)
        sim.corrupt(proposer, EquivocatingProposer(coalition))
        for index in others:
            sim.corrupt(index, EquivocatingVoter(coalition))
        assert sim.power_of(sorted(sim.byzantine)) == sim.validators.max_faulty_power + 1
        sim.run(5000)
        assert not sim.agreement(), "a coalition above the fault bound should be able to fork"
        assert len(sim.decided_values()) == 2
        # each side holds a perfectly valid commit: this is exactly what the bound is for
        assert sim.commits_verify()


# -- the locking rule -----------------------------------------------------------------------------


class LockAttacker(Adversary):
    """Scripted Byzantine validator Z (the proposer of round 1).

    Round 0: helps A and B (not C) to a quorum of prevotes for the proposed value V,
    then sends its precommit for V to A alone (so only A can decide V) and a nil
    precommit to B and C.  Round 1: proposes a different value W to B and C and
    votes for it.
    """

    W = b"blk:ok:the-conflicting-value"

    def __init__(self, a, b, c):
        self.a, self.b, self.c = a, b, c
        self.done = False

    def on_message(self, src, message):
        ctx = self.ctx
        if self.done or not isinstance(message, Proposal) or message.round != 0:
            return
        self.done = True
        v = ctx.app.value_id(message.value)
        w = ctx.app.value_id(self.W)
        for dst in (self.a, self.b):
            ctx.send(dst, ctx.vote(PREVOTE, 0, v))
        ctx.send(self.a, ctx.vote(PRECOMMIT, 0, v))
        for dst in (self.b, self.c):
            ctx.send(dst, ctx.vote(PRECOMMIT, 0, None))
            ctx.send(dst, ctx.proposal(1, self.W))
            ctx.send(dst, ctx.vote(PREVOTE, 1, w))
            ctx.send(dst, ctx.vote(PRECOMMIT, 1, w))


HEAL = 3000


def locking_scenario(seed):
    """A quorum of prevotes for V in round 0 is seen by A and B only; A decides V.
    Until HEAL, C hears nothing of round 0 from A and B, and Z's precommit for V
    stays with A.  Then W is proposed in round 1."""
    sim = Simulation(4, seed=seed)
    a, z, b, c = (sim.proposer_index(r) for r in range(4))
    sim.corrupt(z, LockAttacker(a, b, c))
    z_key = sim.keys[z].public_key

    def drop(src, dst, message, now):
        if now >= HEAL:
            return False
        if message.round == 0 and c in (src, dst) and (a in (src, dst) or b in (src, dst)):
            return True
        return (
            isinstance(message, Vote)
            and message.round == 0
            and message.type == PRECOMMIT
            and message.validator == z_key
            and message.value_id is not None
            and dst != a
        )

    sim.drop_filter = drop
    return sim, a, z, b, c


def round_one_prevote(sim, index):
    (vote,) = [m for m in sim.nodes[index].sent if isinstance(m, Vote) and m.type == PREVOTE and m.round == 1]
    return vote


def test_locking_rule_locked_validators_do_not_prevote_a_different_value():
    w = Simulation(1).nodes[0].app.value_id(LockAttacker.W)
    for seed in SEEDS:
        sim, a, z, b, c = locking_scenario(seed)
        sim.run(HEAL - 1)
        v = sim.decisions()[a].commit.block_hash
        assert set(sim.decisions()) == {a} and v != w  # only A has decided, and it decided V
        # B precommitted V in round 0, so it is locked and answers W with nil; C is not and takes W
        assert [m.value_id for m in sim.nodes[b].sent if isinstance(m, Vote) and m.round == 0] == [v, v]
        assert round_one_prevote(sim, b).value_id is None
        assert round_one_prevote(sim, c).value_id == w
        for index in (b, c):  # nobody ever precommits W
            assert all(m.value_id != w for m in sim.nodes[index].sent if isinstance(m, Vote) and m.type == PRECOMMIT)
        assert_safe(sim)
        sim.run(LONG)  # the network heals
        assert_safe(sim)
        assert_live(sim)
        assert sim.decided_values() == {v}


def test_locking_scenario_forks_when_the_lock_check_is_removed(monkeypatch):
    """The same runs with the locking rule switched off: B abandons V, W gets a quorum,
    and B and C decide W although A decided V.  So the scenario above really tests the
    rule, and the simulator really can see a fork."""
    monkeypatch.setattr(ConsensusCore, "_lock_permits", lambda self, value_id, valid_round: True)
    for seed in SEEDS:
        sim, a, z, b, c = locking_scenario(seed)
        sim.run(LONG)
        assert not sim.agreement()
        assert sim.decisions()[b].value == sim.decisions()[c].value == LockAttacker.W
        assert sim.decisions()[a].value != LockAttacker.W


# -- equivocation ---------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["equivocating-voter", "equivocating-proposer"])
def test_evidence_is_produced_against_equivocating_voters(kind):
    for seed in SEEDS:
        sim = corrupt(Simulation(4, seed=seed), [kind])
        (culprit,) = sim.byzantine
        sim.run(3000, stop_when_decided=False)  # let gossip carry both votes to the same node
        assert_safe(sim)
        assert_live(sim)
        assert sim.evidence_against() == {culprit}
        found = [e for node in sim.nodes if node.core is not None for e in node.core.evidence]
        assert found and all(e.validator == sim.keys[culprit].public_key for e in found)
        assert all(verify_evidence(e, sim.validators, sim.chain_id) for e in found)
        assert all(e.vote_a.value_id != e.vote_b.value_id for e in found)


def test_no_evidence_without_equivocation():
    for seed in SEEDS:
        sim = corrupt(Simulation(7, seed=seed, network=harsh()), ["silent", "invalid-voter"])
        sim.run(4000, stop_when_decided=False)
        assert_safe(sim)
        assert sim.evidence_against() == set()


def test_an_equivocating_proposer_cannot_stop_the_chain():
    """Z proposes V to two honest validators and W to the third and prevotes each to its
    audience.  The two see a quorum for V and lock it; the third must be able to see the
    same quorum once Z's other prevote reaches it, or nothing is ever decided."""
    for seed in SEEDS:
        sim = Simulation(4, seed=seed)
        sim.corrupt(sim.proposer_index(0), EquivocatingProposer(vote_types=(PREVOTE,)))
        sim.run(LONG)
        assert_safe(sim)
        assert_live(sim)


def test_counting_only_first_votes_would_let_one_equivocator_halt_the_chain(monkeypatch):
    """Why an equivocator's second vote is counted for a value that already has honest
    support: with strictly "only the first vote counts", the scenario above never
    decides.  One Byzantine validator of four halts the chain on a perfect network."""
    monkeypatch.setattr(core_module._VoteSet, "add_conflicting", lambda self, vote, power: None)
    for seed in range(3):
        sim = Simulation(4, seed=seed)
        sim.corrupt(sim.proposer_index(0), EquivocatingProposer(vote_types=(PREVOTE,)))
        sim.run(20_000)
        assert sim.decisions() == {}
        assert min(node.core.round for node in sim.nodes if node.core is not None) > 10


# -- crash and restart: the sign guard ----------------------------------------------------------------


def crash_after_signing(seed, guard_dir):
    """The round-0 proposer signs its proposal and prevote, crashes and comes back
    while the round is still open (the others cannot finish it without it being
    heard: the network is slow)."""
    sim = Simulation(4, seed=seed, guard_dir=guard_dir, network=NetworkConfig(min_delay_ms=20, max_delay_ms=30))
    victim = sim.proposer_index(0)
    sim.schedule_crash(victim, 1)
    sim.schedule_restart(victim, 10)
    return sim, victim


def test_sign_guard_prevents_double_signing_across_a_crash_and_restart(tmp_path):
    for seed in SEEDS:
        directory = tmp_path / str(seed)
        directory.mkdir()
        sim, victim = crash_after_signing(seed, str(directory))
        sim.run(LONG)
        assert sim.double_signs() == []
        assert [type(m).__name__ for m in sim.nodes[victim].sent[:2]] == ["Proposal", "Vote"]  # it did sign before the crash
        assert_safe(sim)
        assert_live(sim)


def test_without_a_sign_guard_file_the_restarted_validator_double_signs():
    """The sanity check: the same crash with memory-only records produces two proposals
    and two prevotes for round 0, and the other validators hold evidence of it."""
    for seed in SEEDS:
        sim, victim = crash_after_signing(seed, None)
        sim.run(LONG)
        conflicts = sim.double_signs()
        assert conflicts
        assert {type(first).__name__ for first, _ in conflicts} == {"Proposal", "Vote"}
        assert all(first.round == second.round == 0 for first, second in conflicts)
        assert victim in sim.evidence_against()


@pytest.mark.parametrize("n", [4, 7])
def test_random_crashes_and_restarts_with_sign_guards(tmp_path, n):
    for seed in SEEDS:
        directory = tmp_path / str(seed)
        directory.mkdir()
        rng = random.Random(seed)
        sim = Simulation(n, seed=seed, guard_dir=str(directory), network=harsh(stable_at_ms=1500))
        faulty = (n - 1) // 3
        for index in rng.sample(range(n), faulty):
            crash_at = rng.randrange(0, 600)
            sim.schedule_crash(index, crash_at)
            sim.schedule_restart(index, crash_at + rng.randrange(1, 800))
        sim.run(LONG)
        assert sim.double_signs() == []
        assert_safe(sim)
        assert_live(sim)


def test_restarted_validator_that_precommitted_does_not_help_a_different_value(tmp_path):
    """Crash-restart combined with the locking scenario: B precommits V, loses its
    memory and is then offered W.  Its guard file tells it that it may be locked."""
    for seed in SEEDS:
        directory = tmp_path / str(seed)
        directory.mkdir()
        sim, a, z, b, c = locking_scenario(seed)
        sim.guard_dir = str(directory)
        # B crashes after round 0's precommit and before it would enter round 1
        sim.timeouts = core_module.TimeoutConfig(propose_ms=200, prevote_ms=100, precommit_ms=400, delta_ms=50)
        sim.schedule_crash(b, 300)
        sim.schedule_restart(b, 320)
        sim.run(HEAL - 1)
        before_crash = [m for m in sim.nodes[b].sent if isinstance(m, Vote) and m.round == 0]
        assert [m.type for m in before_crash] == [PREVOTE, PRECOMMIT] and before_crash[1].value_id is not None
        w = sim.nodes[a].app.value_id(LockAttacker.W)
        assert round_one_prevote(sim, b).value_id is None  # not W
        assert set(sim.decisions()) == {a}
        sim.run(LONG)
        assert sim.double_signs() == []
        assert_safe(sim)
        assert_live(sim)
        assert w not in sim.decided_values()


# -- randomized runs -------------------------------------------------------------------------------------


def random_run(seed, sizes=(4, 5, 7)):
    """A random validator set, random Byzantine validators within the fault bound,
    random partitions and a network that is harsh until it stabilises."""
    rng = random.Random(f"scenario:{seed}")
    n = rng.choice(sizes)
    powers = [rng.choice([1, 1, 1, 2, 3]) for _ in range(n)]
    sim = Simulation(n, seed=seed, powers=powers, height=rng.randrange(1, 50))
    bound = sim.validators.max_faulty_power
    coalition = Coalition()
    candidates = list(range(n))
    rng.shuffle(candidates)
    for index in candidates:
        if sim.power_of(sorted(sim.byzantine) + [index]) <= bound and rng.randrange(4):
            sim.corrupt(index, ADVERSARIES[rng.choice(sorted(ADVERSARIES))](coalition))
    stable = rng.choice([0, 800, 2500])
    partitions = []
    for _ in range(rng.randrange(3) if stable else 0):
        members = list(range(n))
        rng.shuffle(members)
        cut = rng.randrange(1, n)
        left, right = members[:cut], members[cut:]
        bridges = set(rng.sample(sorted(sim.byzantine), rng.randint(0, len(sim.byzantine))))
        start = rng.randrange(0, stable)
        partitions.append(
            Partition((frozenset(left) - bridges, frozenset(right) - bridges), start, rng.randrange(start, stable) + 1)
        )
    sim.network = NetworkConfig(
        max_delay_ms=rng.choice([5, 30, 80]),
        stable_at_ms=stable,
        chaos_max_delay_ms=rng.choice([0, 300, 900]),
        drop_permille=rng.choice([0, 100, 400]),
        duplicate_permille=rng.choice([0, 200]),
        partitions=tuple(partitions),
        gossip_interval_ms=rng.choice([50, 100, 250]),
    )
    return sim


def check_random_run(seed, sizes=(4, 5, 7)):
    sim = random_run(seed, sizes)
    if sim.network.stable_at_ms:
        sim.run(sim.network.stable_at_ms)
        assert_safe(sim)
    sim.run(LONG)
    assert_safe(sim)
    assert_live(sim)


def test_randomized_runs():
    for seed in range(40):
        check_random_run(seed)


@pytest.mark.slow
def test_randomized_runs_long():
    for seed in range(1000, 1600):
        check_random_run(seed, sizes=(4, 5, 7, 10))


# -- everything at once ----------------------------------------------------------------------------------


def mixed_run(seed, directory, sizes=(4, 5, 7)):
    """The random scenario above (Byzantine validators of every kind within the fault bound,
    partitions, a network that loses, delays and duplicates until it stabilises) with crashes
    on top: every honest validator may crash several times, half of the time in the middle of
    a step, and comes back from its sign guard and write-ahead log.  One run in three also
    prunes rounds that are far behind."""
    sim = random_run(seed, sizes)
    rng = random.Random(f"mixed:{seed}")
    sim.guard_dir = sim.wal_dir = str(directory)
    if rng.randrange(3) == 0:
        sim.core_options["max_round_lookbehind"] = rng.choice([1, 2, 4])
    horizon = max(sim.network.stable_at_ms, 600)
    for index in sim.honest:
        at = rng.randrange(0, 200)
        for _ in range(rng.randrange(0, 4)):
            at += rng.randrange(10, horizon // 2)
            sim.schedule_crash(index, at, mid_step=rng.random() < 0.5)
            at += rng.randrange(5, 300)
            sim.schedule_restart(index, at)
    return sim


def check_mixed_run(seed, directory, sizes=(4, 5, 7)):
    """Agreement after every single event; everything else that must hold when the network
    stabilises and at the end; and the run does end with every honest validator decided."""
    directory.mkdir()
    sim = mixed_run(seed, directory, sizes)
    checked = [0, 0]  # events seen, decisions checked

    def after_every_event(sim):
        checked[0] += 1
        assert sim.agreement(), f"fork in run {seed} at {sim.now} ms: {sim.decision_log}"
        if len(sim.decision_log) > checked[1]:
            checked[1] = len(sim.decision_log)
            assert sim.commits_verify(), seed

    sim.step_hook = after_every_event
    if sim.network.stable_at_ms:
        sim.run(sim.network.stable_at_ms)
        assert_safe(sim)
    sim.run(LONG)
    assert_safe(sim)
    assert_live(sim)
    assert checked[0] > 0 and checked[1] == len(sim.decision_log) >= len(sim.honest)
    assert sim.proposal_evidence_against() <= set(sim.byzantine)
    for node in sim.nodes:
        if node.core is not None:
            for evidence in node.core.proposal_evidence:
                assert verify_evidence(evidence, sim.validators, sim.chain_id)
    sim.close()
    return {
        "events": checked[0],
        "byzantine": len(sim.byzantine),
        "partitions": len(sim.network.partitions),
        "crashes": len(sim.crash_log),
        "crashes mid-step": sum(1 for _, _, mid_step, _, _ in sim.crash_log if mid_step),
        "crashes while locked": sum(1 for _, _, _, decided, locked in sim.crash_log if not decided and locked >= 0),
        "pruning": "max_round_lookbehind" in sim.core_options,
        "accused of voting twice": len(sim.evidence_against()),
        "accused of proposing twice": len(sim.proposal_evidence_against()),
        "later rounds": max(decision.round for decision in sim.decisions().values()) > 0,
    }


def mixed_totals(seeds, tmp_path, sizes=(4, 5, 7)):
    totals = {}
    for seed in seeds:
        for key, count in check_mixed_run(seed, tmp_path / str(seed), sizes).items():
            totals[key] = totals.get(key, 0) + count
    return totals


@pytest.fixture
def quick_disk(monkeypatch):
    """No waiting for the disk: a simulated crash abandons objects, not the machine, so
    nothing that was written can be lost and ``fsync`` is only time."""
    monkeypatch.setattr(os, "fsync", lambda fd: None)


def test_the_simulator_refuses_core_options_it_does_not_know():
    with pytest.raises(TypeError):
        Simulation(4, core_options={"max_round_lookbehnid": 2})
    assert Simulation(4, core_options={"max_round_lookbehind": 2}).run(LONG).all_decided()


def test_everything_at_once(tmp_path, quick_disk):
    totals = mixed_totals(range(16), tmp_path)
    # the runs do mix what they claim to mix
    assert totals["byzantine"] >= 20 and totals["partitions"] >= 8 and totals["pruning"] >= 3
    assert totals["crashes"] >= 60 and totals["crashes mid-step"] >= 20 and totals["crashes while locked"] >= 3
    assert totals["accused of voting twice"] >= 5 and totals["accused of proposing twice"] >= 1
    assert totals["later rounds"] >= 5


@pytest.mark.slow
def test_everything_at_once_long(tmp_path, quick_disk):
    """About 400 runs with up to ten validators; agreement is asserted after each of some
    300 000 events."""
    totals = mixed_totals(range(3000, 3400), tmp_path, sizes=(4, 5, 7, 10))
    assert totals["events"] >= 200_000
    assert totals["byzantine"] >= 500 and totals["partitions"] >= 150 and totals["pruning"] >= 80
    assert totals["crashes"] >= 2000 and totals["crashes mid-step"] >= 500 and totals["crashes while locked"] >= 150
    assert totals["accused of voting twice"] >= 150 and totals["accused of proposing twice"] >= 40
    assert totals["later rounds"] >= 100
