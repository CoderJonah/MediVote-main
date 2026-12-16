"""The independent audit: an honest election verifies, and every lie is pinned to its check.

:func:`build` plays a whole election with the protocol functions, the way a
chain would (ceremony, roll, ballots, decryption, tally), and returns the
public transcript together with the secrets, so that the attack tests can
make *well-formed* lies (a properly proven batch under the wrong index, a
second ballot from the same voter, a registered key added late) instead of
only flipping bytes.  The builder derives the tie-break base, the ballots
digest and the seed from literal tags, not from the audit module, so the
defaults of ``AuditParams`` are pinned by every honest test.

Each attack test changes one thing and asserts the exact list of checks that
fail on their own evidence (``AuditReport.failed_names()``).
"""

from __future__ import annotations

import ast
import pathlib
from dataclasses import dataclass, replace
from functools import lru_cache
from typing import Any, Callable, Sequence

import pytest

from medivote.audit import (
    VERDICT_FAILED,
    VERDICT_INCOMPLETE,
    VERDICT_VERIFIED,
    AnnouncedResult,
    AuditParams,
    AuditReport,
    ElectionTranscript,
    audit_election,
    ballots_digest,
    find_ballot,
    tie_break_base,
    tie_seed_from_point,
)
from medivote.codec import canonical_bytes, hash_obj, tagged_hash, to_hex
from medivote.crypto import dlog, kem
from medivote.crypto import ring as lsag
from medivote.crypto.group import N, Point, base_mul, hash_to_point, hash_to_scalar
from medivote.crypto.sigs import SigningKey
from medivote.protocol.ballot import (
    RankedBallot,
    ballot_context,
    encode_ranking,
    open_ranked_ballot,
)
from medivote.protocol.decryption import DecryptionBatch, combine, make_batch
from medivote.protocol.dkg import TrusteeSession, make_complaint, simulate_ceremony
from medivote.protocol.election import ElectionConfig, TrusteeInfo
from medivote.protocol.pairwise import add_ballots, matrix_from_totals
from medivote.protocol.roll import RollEntry, assign_rings, ring_of
from medivote.protocol.voter import VoterKey, cast_ballot
from medivote.tally import tally

RANKED = "encrypted_ranking"
PAIRWISE = "pairwise"

# The centre squeeze: candidate 1 beats both others head to head, instant
# runoff eliminates 1 first and elects 0.  condorcet_irv and irv disagree.
SQUEEZE = ((0, 1, 2), (0, 1, 2), (2, 1, 0), (2, 1, 0), (1, 0, 2))
PAIRWISE_VOTES = ((0, 1, 2), (1, 0, 2), (1, 2, 0), (2, 1, 0))


@dataclass(frozen=True)
class Built:
    """An election played to the end: the public transcript and everybody's secrets."""

    transcript: ElectionTranscript
    config: ElectionConfig
    election_id: bytes
    election_key: Point
    sessions: tuple[TrusteeSession, ...]
    transport_secrets: tuple[int, ...]
    voters: tuple[VoterKey, ...]
    rings: tuple[tuple[Point, ...], ...]
    bases: tuple[Point, ...]


def voter_key(label: int) -> VoterKey:
    return VoterKey(hash_to_scalar("test/audit/voter", bytes([label])))


def make_config(mode: str, n_trustees: int, threshold: int, secrets: Sequence[int], **changes: Any) -> ElectionConfig:
    fields: dict[str, Any] = {
        "chain_id": "audit-test",
        "title": "Audit test election",
        "candidates": ("Ada", "Grace", "Linus"),
        "ballot_mode": mode,
        "tally_rule": "condorcet_irv" if mode == RANKED else "schulze",
        "allow_truncation": False,
        "opens_at_ms": 1000,
        "closes_at_ms": 2000,
        "registrar": SigningKey(bytes([1]) * 32).public_key,
        "trustees": tuple(
            TrusteeInfo(
                name=f"trustee-{i + 1}",
                sign_key=SigningKey(bytes([10 + i]) * 32).public_key,
                transport_key=base_mul(secrets[i]),
            )
            for i in range(n_trustees)
        ),
        "threshold": threshold,
        "ring_size": 3,
        "nonce": bytes(16),
    }
    fields.update(changes)
    return ElectionConfig(**fields)


def chain_bases(config: ElectionConfig, ballots: Sequence[Any]) -> list[Point]:
    """The bases as the documented defaults define them, written out with literal tags."""
    election_id = config.election_id
    digest = tagged_hash(
        "medivote/election/ballots",
        election_id,
        *(canonical_bytes(ballot.to_obj()) for ballot in ballots),
    )
    bases = [hash_to_point("election/tie-base", election_id, digest)]
    if config.ballot_mode == RANKED:
        bases += [ballot.box.ephemeral for ballot in ballots]
    elif ballots:
        bases += [total.a for total in add_ballots(config, ballots)]
    return bases


def announce(
    config: ElectionConfig,
    election_key: Point,
    ballots: Sequence[Any],
    combined: Sequence[Point],
    seed: bytes,
) -> AnnouncedResult:
    """What an honest chain announces, given the combined decryption shares."""
    n = config.n_candidates
    if config.ballot_mode == RANKED:
        opened = [
            open_ranked_ballot(config, election_key, ballot, shared)
            for ballot, shared in zip(ballots, combined[1:])
        ]
        rankings = [ranking for ranking in opened if ranking is not None]
        outcome = tally(config.tally_rule, n, rankings=rankings, tie_seed=seed)
        spoiled = len(opened) - len(rankings)
    else:
        totals = [
            dlog.solve(total.b - shared, len(ballots))
            for total, shared in zip(add_ballots(config, ballots), combined[1:])
        ]
        if not ballots:
            totals = [0] * (n * (n - 1) // 2)
        matrix = matrix_from_totals(n, totals, len(ballots))
        outcome = tally(config.tally_rule, n, pairwise=matrix, tie_seed=seed)
        spoiled = 0
    return AnnouncedResult(
        rule=config.tally_rule,
        winner=outcome.winner,
        ballots=len(ballots),
        spoiled=spoiled,
        pairwise=outcome.pairwise,
        tie_seed=seed,
    )


def decrypt_and_announce(
    config: ElectionConfig,
    election_key: Point,
    sessions: Sequence[TrusteeSession],
    ballots: Sequence[Any],
    trustees: Sequence[int],
) -> tuple[tuple[DecryptionBatch, ...], AnnouncedResult, tuple[Point, ...]]:
    election_id = config.election_id
    bases = chain_bases(config, ballots)
    batches: list[DecryptionBatch] = []
    for index in trustees:
        share = sessions[index - 1].final_share()
        if index == trustees[0] and len(bases) > 2:
            # One trustee publishes in two batches, as a chain with a batch limit would see.
            batches.append(make_batch(election_id, index, share, 0, bases[:2]))
            batches.append(make_batch(election_id, index, share, 2, bases[2:]))
        else:
            batches.append(make_batch(election_id, index, share, 0, bases))
    contributions = {
        index: [base * sessions[index - 1].final_share() for base in bases]
        for index in trustees[: config.threshold]
    }
    combined = combine(config.threshold, contributions)
    seed = tagged_hash("medivote/election/tie-seed", election_id, combined[0].to_bytes())
    result = announce(config, election_key, ballots, combined, seed)
    return tuple(batches), result, tuple(bases)


def build(
    mode: str,
    votes: Sequence[Sequence[int]],
    *,
    n_trustees: int = 3,
    threshold: int = 2,
    extra_voters: int = 0,
    deciding: Sequence[int] = (1, 3),
    extra_ballots: Callable[[ElectionConfig, Point, Any, Sequence[VoterKey]], Sequence[Any]]
    | None = None,
    **config_changes: Any,
) -> Built:
    """Play an election: ``votes[k]`` is voter ``k``'s ranking; ``deciding`` trustees decrypt."""
    secrets = tuple(
        hash_to_scalar("test/audit/transport", bytes([i])) for i in range(1, n_trustees + 1)
    )
    config = make_config(mode, n_trustees, threshold, secrets, **config_changes)
    election_id = config.election_id
    sessions, (election_key, _) = simulate_ceremony(election_id, threshold, n_trustees, secrets)
    voters = tuple(voter_key(label) for label in range(len(votes) + extra_voters))
    roll = tuple(voter.registration(election_id) for voter in voters)
    rings = assign_rings(election_id, [voter.public for voter in voters], config.ring_size)
    ballots = tuple(
        cast_ballot(config, election_key, rings, voter, ranking)
        for voter, ranking in zip(voters, votes)
    )
    if extra_ballots is not None:
        ballots += tuple(extra_ballots(config, election_key, rings, voters))
    batches, result, bases = decrypt_and_announce(config, election_key, sessions, ballots, deciding)
    transcript = ElectionTranscript(
        election=config,
        dkg_commitments=tuple(session.commitment for session in sessions),
        dkg_shares=tuple(session.shares() for session in sessions),
        dkg_complaints=(),
        roll=roll,
        ballots=ballots,
        decryption_batches=batches,
        result=result,
    )
    return Built(
        transcript=transcript,
        config=config,
        election_id=election_id,
        election_key=election_key,
        sessions=tuple(sessions),
        transport_secrets=secrets,
        voters=voters,
        rings=rings,
        bases=bases,
    )


@lru_cache(maxsize=None)
def ranked() -> Built:
    return build(RANKED, SQUEEZE)


@lru_cache(maxsize=None)
def pairwise() -> Built:
    return build(PAIRWISE, PAIRWISE_VOTES)


def built(mode: str) -> Built:
    return ranked() if mode == RANKED else pairwise()


def redo_decryption(b: Built, ballots: Sequence[Any], **changes: Any) -> ElectionTranscript:
    """The transcript an honest chain would hold had it accepted ``ballots`` instead."""
    batches, result, _ = decrypt_and_announce(b.config, b.election_key, b.sessions, ballots, (1, 3))
    return replace(
        b.transcript, ballots=tuple(ballots), decryption_batches=batches, result=result, **changes
    )


def failed(report: AuditReport) -> tuple[str, ...]:
    assert report.verdict == VERDICT_FAILED and not report.ok
    return report.failed_names()


BOTH = pytest.mark.parametrize("mode", [RANKED, PAIRWISE])


# -- the honest path -----------------------------------------------------------------


@BOTH
def test_honest_election_verifies(mode: str) -> None:
    b = built(mode)
    report = audit_election(b.transcript)
    assert report.verdict == VERDICT_VERIFIED, report.summary()
    assert report.ok and report.failures() == ()
    assert all(check.passed and not check.skipped for check in report.checks)
    assert report.election_id == b.election_id
    assert report.election_key == b.election_key
    assert report.recomputed == b.transcript.result
    names = [check.name for check in report.checks]
    assert len(set(names)) == len(names)
    expected = [
        "definition.valid",
        "definition.binding",
        "ceremony.commitments",
        "ceremony.shares",
        "ceremony.complaints",
        "ceremony.keys",
        "roll.entries",
        "roll.distinct",
        "roll.rings",
        "ballots.valid",
        "ballots.unique",
        *(["ballots.totals"] if mode == PAIRWISE else []),
        "decryption.bases",
        "decryption.batches",
        "decryption.threshold",
        "decryption.combine",
        "result.open",
        "result.tally",
        "result.rule",
        "result.tie_seed",
        "result.counts",
        "result.pairwise",
        "result.winner",
    ]
    assert names == expected
    assert all(isinstance(t, tuple) and len(t) == 3 for t in map(lambda c: c.as_tuple(), report.checks))


def test_ranked_result_is_the_condorcet_winner_and_irv_is_reported_as_different() -> None:
    report = audit_election(ranked().transcript)
    assert report.recomputed is not None
    assert report.recomputed.winner == 1
    assert report.recomputed.ballots == 5 and report.recomputed.spoiled == 0
    assert report.recomputed.pairwise == ((0, 2, 3), (3, 0, 3), (2, 2, 0))
    winners = dict(report.rule_winners)
    assert set(winners) == {
        "condorcet_irv", "irv", "ranked_pairs", "schulze", "minimax", "copeland", "borda"
    }
    assert winners["condorcet_irv"] == 1 and winners["irv"] == 0
    assert report.differing_rules == ("irv",)  # information: the verdict is still verified
    assert report.ok
    assert "irv" in report.summary()


def test_pairwise_result_and_the_rules_that_apply() -> None:
    report = audit_election(pairwise().transcript)
    assert report.recomputed is not None
    assert report.recomputed.winner == 1
    assert report.recomputed.pairwise == ((0, 1, 2), (3, 0, 3), (2, 1, 0))
    # condorcet_irv and irv need the rankings, which this mode never opens.
    assert [rule for rule, _ in report.rule_winners] == [
        "ranked_pairs", "schulze", "minimax", "copeland", "borda"
    ]
    assert report.differing_rules == ()


def test_report_encodes_canonically() -> None:
    report = audit_election(ranked().transcript)
    obj = report.to_obj()
    assert canonical_bytes(obj)
    assert obj["verdict"] == "verified" and obj["election_id"] == ranked().election_id.hex()
    assert obj["checks"][0] == {
        "detail": report.checks[0].detail,
        "name": "definition.valid",
        "passed": True,
        "skipped": False,
    }


def test_any_threshold_set_of_trustees_gives_the_same_result() -> None:
    b = ranked()
    batches, result, _ = decrypt_and_announce(
        b.config, b.election_key, b.sessions, b.transcript.ballots, (2, 3)
    )
    assert result == b.transcript.result
    report = audit_election(replace(b.transcript, decryption_batches=batches))
    assert report.ok, report.summary()
    # All three trustees publishing is fine too (more than the threshold).
    more = b.transcript.decryption_batches + batches
    assert audit_election(replace(b.transcript, decryption_batches=more)).ok


def test_the_audit_module_does_not_import_the_chain() -> None:
    package = pathlib.Path(__file__).resolve().parents[2] / "medivote" / "audit"
    files = sorted(package.glob("*.py"))
    assert len(files) == 3
    for path in files:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            modules: list[str] = []
            if isinstance(node, ast.Import):
                modules = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                modules = [(node.module or "")] + [alias.name for alias in node.names]
            assert not any(
                part == "chain" for module in modules for part in module.split(".")
            ), path.name


# -- the default parameters ----------------------------------------------------------


def test_default_helpers_match_the_documented_formulas() -> None:
    b = ranked()
    ballots = b.transcript.ballots
    digest = ballots_digest(b.election_id, ballots)
    assert digest == tagged_hash(
        "medivote/election/ballots", b.election_id, *(canonical_bytes(x.to_obj()) for x in ballots)
    )
    assert tie_break_base(b.election_id, digest) == b.bases[0]
    assert tie_break_base(b.election_id, digest) == hash_to_point(
        "election/tie-base", b.election_id, digest
    )
    point = b.bases[1]
    assert tie_seed_from_point(b.election_id, point) == tagged_hash(
        "medivote/election/tie-seed", b.election_id, point.to_bytes()
    )
    assert ballots_digest(b.election_id, ballots[::-1]) != digest  # the order counts
    assert ballots_digest(b.election_id, ballots[1:]) != digest


@pytest.mark.parametrize(
    "params, check",
    [
        (AuditParams(tie_base_tag="election/other-base"), "decryption.batches"),
        (AuditParams(ballots_digest_tag="medivote/election/other"), "decryption.batches"),
        (AuditParams(tie_seed_tag="medivote/election/other-seed"), "result.tie_seed"),
    ],
)
def test_a_parameter_that_differs_from_the_chain_fails_exactly_one_check(
    params: AuditParams, check: str
) -> None:
    assert failed(audit_election(ranked().transcript, params)) == (check,)


def test_custom_digest_and_seed_functions_are_used() -> None:
    b = pairwise()
    calls: list[str] = []

    def digest(election_id: bytes, ballots: Sequence[Any]) -> bytes:
        calls.append("digest")
        assert election_id == b.election_id and tuple(ballots) == b.transcript.ballots
        return ballots_digest(election_id, ballots)

    def seed(election_id: bytes, point: Point) -> bytes:
        calls.append("seed")
        return tie_seed_from_point(election_id, point)

    report = audit_election(b.transcript, AuditParams(ballots_digest=digest, tie_seed=seed))
    assert report.ok and calls == ["digest", "seed"]

    def other_seed(election_id: bytes, point: Point) -> bytes:
        return b"\x07" * 32

    report = audit_election(b.transcript, AuditParams(tie_seed=other_seed))
    assert failed(report) == ("result.tie_seed",)


def test_parameter_functions_that_misbehave_fail_a_check_and_do_not_raise() -> None:
    b = ranked()

    def boom(*_: Any) -> bytes:
        raise RuntimeError("no")

    assert failed(audit_election(b.transcript, AuditParams(ballots_digest=boom))) == (
        "decryption.bases",
    )
    assert failed(audit_election(b.transcript, AuditParams(tie_seed=boom))) == ("result.tally",)
    not_bytes: Any = lambda *_: "text"  # noqa: E731
    assert failed(audit_election(b.transcript, AuditParams(ballots_digest=not_bytes))) == (
        "decryption.bases",
    )
    assert failed(audit_election(b.transcript, AuditParams(tie_seed=not_bytes))) == ("result.tally",)
    for seed in (b"", bytes(65)):
        fixed: Any = lambda *_, seed=seed: seed  # noqa: E731
        report = audit_election(b.transcript, AuditParams(tie_seed=fixed))
        assert failed(report) == ("result.tally",)
        assert report.recomputed is None and canonical_bytes(report.to_obj())
    # Something that is not AuditParams at all falls back to the defaults.
    anything: Any = "params"
    assert audit_election(b.transcript, anything).ok


# -- breaking one thing at a time: the ballots ---------------------------------------


def outsider_ballot(b: Built, ranking: Sequence[int] = (0, 1, 2)) -> Any:
    """A ballot that is perfect in every way except that its signer is not on the roll.

    It is ring-signed against a ring in which one member's key was replaced by
    the outsider's own, so it verifies against that made-up ring only.
    """
    outsider = voter_key(200)
    ring = (outsider.public, *b.rings[0][1:])
    fake_rings = (ring, *b.rings[1:])
    ballot = cast_ballot(b.config, b.election_key, fake_rings, outsider, ranking)
    assert ballot.ring_index == 0
    return ballot


@BOTH
def test_forged_ballot_fails_ballots_valid(mode: str) -> None:
    b = built(mode)
    forged = outsider_ballot(b)
    # Even with decryption shares and a result computed for the padded ballot box:
    transcript = redo_decryption(b, b.transcript.ballots + (forged,))
    report = audit_election(transcript)
    assert failed(report) == ("ballots.valid",)
    check = report.check("ballots.valid")
    assert check is not None and f"ballot {len(b.voters)} does not verify" in check.detail
    assert report.recomputed is None
    skipped = {c.name for c in report.checks if c.skipped}
    assert {"decryption.bases", "decryption.batches", "result.open", "result.winner"} <= skipped


@BOTH
def test_ballot_with_a_changed_ciphertext_fails_ballots_valid(mode: str) -> None:
    b = built(mode)
    ballots = list(b.transcript.ballots)
    victim = ballots[2]
    if mode == RANKED:
        box = victim.box
        flipped = bytes([box.ciphertext[0] ^ 1]) + box.ciphertext[1:]
        ballots[2] = replace(victim, box=replace(box, ciphertext=flipped))
    else:
        swapped = (victim.ciphertexts[1], victim.ciphertexts[0], *victim.ciphertexts[2:])
        ballots[2] = replace(victim, ciphertexts=swapped)
    report = audit_election(replace(b.transcript, ballots=tuple(ballots)))
    assert failed(report) == ("ballots.valid",)


@BOTH
def test_ballot_naming_a_ring_that_does_not_exist_or_the_wrong_ring(mode: str) -> None:
    b = built(mode)
    assert len(b.rings) == 2 or mode == PAIRWISE
    for index in (len(b.rings), 2**40 - 1, -1, True, None, "0")[: 6 if mode == RANKED else 1]:
        ballots = (replace(b.transcript.ballots[0], ring_index=index),) + b.transcript.ballots[1:]
        report = audit_election(replace(b.transcript, ballots=ballots))
        assert failed(report) == ("ballots.valid",), index
    if len(b.rings) > 1:
        other = 1 - b.transcript.ballots[0].ring_index
        ballots = (replace(b.transcript.ballots[0], ring_index=other),) + b.transcript.ballots[1:]
        assert failed(audit_election(replace(b.transcript, ballots=ballots))) == ("ballots.valid",)


@BOTH
def test_second_ballot_from_one_voter_fails_ballots_unique(mode: str) -> None:
    b = built(mode)
    again = cast_ballot(b.config, b.election_key, b.rings, b.voters[0], (2, 0, 1))
    assert again.key_image == b.transcript.ballots[0].key_image
    assert again != b.transcript.ballots[0]
    ballots = b.transcript.ballots + (again,)
    if mode == RANKED:
        # The stuffed box is decrypted and counted by a dishonest chain.
        transcript = redo_decryption(b, ballots)
    else:
        transcript = replace(b.transcript, ballots=ballots)
    report = audit_election(transcript)
    assert failed(report) == ("ballots.unique",)
    check = report.check("ballots.unique")
    assert check is not None and "repeats the key image of ballot 0" in check.detail
    valid = report.check("ballots.valid")
    assert valid is not None and valid.passed  # each ballot alone is a good ballot


@BOTH
def test_the_same_ballot_twice_fails_ballots_unique(mode: str) -> None:
    b = built(mode)
    ballots = b.transcript.ballots + (b.transcript.ballots[1],)
    assert failed(audit_election(replace(b.transcript, ballots=ballots))) == ("ballots.unique",)


@BOTH
def test_dropped_ballot_fails_decryption_batches(mode: str) -> None:
    b = built(mode)
    for drop in (0, len(b.transcript.ballots) - 1):
        ballots = b.transcript.ballots[:drop] + b.transcript.ballots[drop + 1 :]
        report = audit_election(replace(b.transcript, ballots=ballots))
        assert failed(report) == ("decryption.batches",), report.summary()
        assert report.recomputed is None


@BOTH
def test_reordered_ballots_fail_decryption_batches(mode: str) -> None:
    b = built(mode)
    ballots = list(b.transcript.ballots)
    ballots[0], ballots[1] = ballots[1], ballots[0]
    report = audit_election(replace(b.transcript, ballots=tuple(ballots)))
    assert failed(report) == ("decryption.batches",)
    # The ballots themselves are all fine: only their order is not the recorded one.
    for name in ("ballots.valid", "ballots.unique", "decryption.bases"):
        check = report.check(name)
        assert check is not None and check.passed


@BOTH
def test_ballot_of_another_election_fails_the_binding(mode: str) -> None:
    b = built(mode)
    other = build(mode, PAIRWISE_VOTES, nonce=bytes([9]) * 16)
    assert other.election_id != b.election_id
    ballots = b.transcript.ballots + (other.transcript.ballots[0],)
    report = audit_election(replace(b.transcript, ballots=ballots))
    names = failed(report)
    assert names[0] == "definition.binding" and "ballots.valid" in names
    assert "decryption.batches" not in names  # skipped, not failed


# -- breaking one thing at a time: the decryption ------------------------------------


def with_batch(b: Built, number: int, batch: Any) -> ElectionTranscript:
    batches = list(b.transcript.decryption_batches)
    batches[number] = batch
    return replace(b.transcript, decryption_batches=tuple(batches))


@BOTH
def test_swapped_shares_fail_decryption_batches(mode: str) -> None:
    b = built(mode)
    # Trustee 3's one batch covers every position: swap two of its points.
    batch = b.transcript.decryption_batches[-1]
    assert batch.trustee == 3 and batch.first_position == 0
    points = list(batch.points)
    points[1], points[2] = points[2], points[1]
    report = audit_election(with_batch(b, -1, replace(batch, points=tuple(points))))
    assert failed(report) == ("decryption.batches",)
    check = report.check("decryption.batches")
    assert check is not None and "trustee 3" in check.detail


@BOTH
def test_share_swapped_between_trustees_fails_decryption_batches(mode: str) -> None:
    b = built(mode)
    first = b.transcript.decryption_batches[0]  # trustee 1, positions 0..1
    last = b.transcript.decryption_batches[-1]  # trustee 3, positions 0..
    assert first.trustee == 1 and last.trustee == 3
    points = (first.points[0],) + last.points[1:]
    report = audit_election(with_batch(b, -1, replace(last, points=points)))
    assert failed(report) == ("decryption.batches",)


@BOTH
def test_wrong_trustee_index_fails_decryption_batches(mode: str) -> None:
    b = built(mode)
    batch = b.transcript.decryption_batches[-1]
    # Relabelled: trustee 3's batch presented as trustee 2's.
    assert failed(audit_election(with_batch(b, -1, replace(batch, trustee=2)))) == (
        "decryption.batches",
    )
    # Properly proven, but with trustee 1's share under trustee 3's name: the proof is
    # sound for trustee 1's key, and the audit must look the key up by the index inside.
    impostor = make_batch(b.election_id, 3, b.sessions[0].final_share(), 0, list(b.bases))
    assert failed(audit_election(with_batch(b, -1, impostor))) == ("decryption.batches",)
    for index in (0, 4, -1, True, None, "3")[: 6 if mode == RANKED else 1]:
        report = audit_election(with_batch(b, -1, replace(batch, trustee=index)))
        assert failed(report) == ("decryption.batches",), index


@BOTH
def test_batch_at_the_wrong_position_fails_decryption_batches(mode: str) -> None:
    b = built(mode)
    first, second = b.transcript.decryption_batches[:2]
    assert (first.first_position, second.first_position) == (0, 2)
    moves: list[Any] = [
        replace(second, first_position=1),
        replace(second, first_position=len(b.bases)),
        replace(second, first_position=-1),
        replace(second, first_position=2**53),
        replace(second, first_position=True),
        replace(second, points=()),
        replace(second, points=list(second.points)),
    ]
    for moved in moves[: len(moves) if mode == RANKED else 2]:
        report = audit_election(with_batch(b, 1, moved))
        assert failed(report) == ("decryption.batches",), moved.first_position


@BOTH
def test_batch_from_another_election_fails_decryption_batches(mode: str) -> None:
    b = built(mode)
    other = make_batch(b"\x05" * 32, 3, b.sessions[2].final_share(), 0, list(b.bases))
    assert failed(audit_election(with_batch(b, -1, other))) == ("decryption.batches",)


@BOTH
def test_too_few_trustees_fail_the_threshold(mode: str) -> None:
    b = built(mode)
    only_one = tuple(x for x in b.transcript.decryption_batches if x.trustee == 1)
    report = audit_election(replace(b.transcript, decryption_batches=only_one))
    assert failed(report) == ("decryption.threshold",)
    # One trustee complete, the other missing only the last position.
    last = b.transcript.decryption_batches[-1]
    short = make_batch(
        b.election_id, 3, b.sessions[2].final_share(), 0, list(b.bases[:-1])
    )
    report = audit_election(with_batch(b, -1, short))
    assert failed(report) == ("decryption.threshold",)
    check = report.check("decryption.threshold")
    assert check is not None and f"position {len(b.bases) - 1} with 1" in check.detail
    assert last.trustee == 3
    # The same trustee twice is still one trustee.
    twice = only_one + only_one
    assert failed(audit_election(replace(b.transcript, decryption_batches=twice))) == (
        "decryption.threshold",
    )
    assert failed(audit_election(replace(b.transcript, decryption_batches=()))) == (
        "decryption.threshold",
    )


# -- breaking one thing at a time: the announced result ------------------------------


def with_result(b: Built, **changes: Any) -> ElectionTranscript:
    assert b.transcript.result is not None
    return replace(b.transcript, result=replace(b.transcript.result, **changes))


@BOTH
def test_wrong_winner_fails_result_winner(mode: str) -> None:
    b = built(mode)
    for winner in (0, 2, None, True, "1", 1.0)[: 6 if mode == RANKED else 1]:
        report = audit_election(with_result(b, winner=winner))
        assert failed(report) == ("result.winner",), winner
    assert report.recomputed is not None and report.recomputed.winner == 1


@BOTH
def test_wrong_matrix_entry_fails_result_pairwise(mode: str) -> None:
    b = built(mode)
    assert b.transcript.result is not None
    matrix = [list(row) for row in b.transcript.result.pairwise]
    matrix[0][1] += 1
    wrong: list[Any] = [
        tuple(tuple(row) for row in matrix),
        b.transcript.result.pairwise[:2],
        tuple(row[:2] for row in b.transcript.result.pairwise),
        (),
        None,
        ((0, True, 2), (3, 0, 3), (2, 1, 0)),
    ]
    for pairwise_matrix in wrong[: len(wrong) if mode == RANKED else 1]:
        report = audit_election(with_result(b, pairwise=pairwise_matrix))
        assert failed(report) == ("result.pairwise",), pairwise_matrix


@BOTH
def test_wrong_seed_fails_result_tie_seed(mode: str) -> None:
    b = built(mode)
    assert b.transcript.result is not None
    seed = b.transcript.result.tie_seed
    for wrong in (bytes(32), seed[:-1], seed + b"\x00", b"", None, seed.hex())[: 6 if mode == RANKED else 1]:
        report = audit_election(with_result(b, tie_seed=wrong))
        assert failed(report) == ("result.tie_seed",), wrong


@BOTH
def test_wrong_rule_or_counts_fail_their_own_checks(mode: str) -> None:
    b = built(mode)
    assert failed(audit_election(with_result(b, rule="borda"))) == ("result.rule",)
    assert failed(audit_election(with_result(b, rule=None))) == ("result.rule",)
    n = len(b.transcript.ballots)
    for counts in ({"ballots": n + 1}, {"ballots": n - 1}, {"spoiled": 1}, {"ballots": True})[
        : 4 if mode == RANKED else 1
    ]:
        assert failed(audit_election(with_result(b, **counts))) == ("result.counts",), counts
    everything = with_result(b, rule="borda", winner=0, ballots=0, tie_seed=b"x", pairwise=())
    assert failed(audit_election(everything)) == (
        "result.rule",
        "result.tie_seed",
        "result.counts",
        "result.pairwise",
        "result.winner",
    )
    not_a_result: Any = {"winner": 1}
    report = audit_election(replace(b.transcript, result=not_a_result))
    assert failed(report) == ("result.announced",)
    assert report.recomputed is not None  # the audit still says what the result should be


@BOTH
def test_no_result_yet_is_incomplete_not_verified(mode: str) -> None:
    b = built(mode)
    # Shares are in, nothing announced: the audit computes the result itself.
    report = audit_election(replace(b.transcript, result=None))
    assert report.verdict == VERDICT_INCOMPLETE and not report.ok
    assert report.failures() == ()
    assert report.recomputed == b.transcript.result
    assert [c.name for c in report.checks if c.skipped] == ["result.announced"]
    # Voting still open: no shares and no result.
    report = audit_election(replace(b.transcript, result=None, decryption_batches=()))
    assert report.verdict == VERDICT_INCOMPLETE and report.failures() == ()
    assert report.recomputed is None
    for name in ("ballots.valid", "ballots.unique", "roll.rings", "ceremony.keys"):
        check = report.check(name)
        assert check is not None and check.passed


# -- breaking one thing at a time: the roll ------------------------------------------


@BOTH
def test_roll_entry_added_after_the_fact_fails_ballots_valid(mode: str) -> None:
    b = built(mode)
    late = voter_key(99).registration(b.election_id)  # a perfectly good registration
    report = audit_election(replace(b.transcript, roll=b.transcript.roll + (late,)))
    assert failed(report) == ("ballots.valid",)
    # The roll itself is beyond reproach: the ballots were just not signed against it.
    for name in ("roll.entries", "roll.distinct", "roll.rings"):
        check = report.check(name)
        assert check is not None and check.passed


@BOTH
def test_roll_entry_removed_after_the_fact_fails_ballots_valid(mode: str) -> None:
    b = built(mode)
    report = audit_election(replace(b.transcript, roll=b.transcript.roll[1:]))
    assert failed(report) == ("ballots.valid",)


def test_roll_order_does_not_matter() -> None:
    b = ranked()
    assert audit_election(replace(b.transcript, roll=b.transcript.roll[::-1])).ok


def test_roll_entry_without_a_valid_proof_fails_roll_entries() -> None:
    b = ranked()
    foreign = b.voters[0].registration(b"\x01" * 32)  # proof made for another election
    roll = (foreign,) + b.transcript.roll[1:]
    report = audit_election(replace(b.transcript, roll=roll))
    # Same keys, so the rings and the ballots are untouched: only the proof is at fault.
    assert failed(report) == ("roll.entries",)
    stolen = RollEntry(public=b.voters[1].public, proof=b.transcript.roll[0].proof)
    report = audit_election(replace(b.transcript, roll=(b.transcript.roll[0], stolen) + b.transcript.roll[2:]))
    assert failed(report) == ("roll.entries",)
    junk: Any = (None, 7) + b.transcript.roll
    report = audit_election(replace(b.transcript, roll=junk))
    assert failed(report) == ("roll.entries",)
    assert report.check("roll.rings").skipped  # type: ignore[union-attr]


def test_duplicate_roll_entry_fails_roll_distinct() -> None:
    b = ranked()
    roll = b.transcript.roll + (b.transcript.roll[0],)
    report = audit_election(replace(b.transcript, roll=roll))
    assert failed(report) == ("roll.distinct",)
    check = report.check("roll.distinct")
    assert check is not None and "repeats the key of entry 0" in check.detail


def test_negated_key_on_the_roll_fails_roll_distinct() -> None:
    b = ranked()
    twin = VoterKey(N - b.voters[0].secret)
    assert twin.public.x == b.voters[0].public.x and twin.public != b.voters[0].public
    roll = b.transcript.roll + (twin.registration(b.election_id),)
    report = audit_election(replace(b.transcript, roll=roll))
    names = failed(report)
    assert names[0] == "roll.distinct"
    check = report.check("roll.distinct")
    assert check is not None and "x-coordinate of entry 0" in check.detail
    entries = report.check("roll.entries")
    assert entries is not None and entries.passed  # the twin's own proof is valid


def test_roll_too_small_for_rings() -> None:
    b = ranked()
    report = audit_election(replace(b.transcript, roll=b.transcript.roll[:1]))
    assert "roll.rings" in failed(report)
    assert "roll.rings" in failed(audit_election(replace(b.transcript, roll=())))
    not_a_roll: Any = None
    assert failed(audit_election(replace(b.transcript, roll=not_a_roll))) == ("roll.entries",)


# -- breaking one thing at a time: the key ceremony ----------------------------------


def test_missing_duplicate_or_foreign_commitment_fails_ceremony_commitments() -> None:
    b = ranked()
    commitments = b.transcript.dkg_commitments
    cases: list[Any] = [
        commitments[:2],  # one missing
        commitments + (commitments[0],),  # one twice
        (commitments[0], commitments[0], commitments[2]),  # twice and one missing
        (replace(commitments[0], index=2),) + commitments[1:],  # relabelled
        (replace(commitments[0], index=4),) + commitments[1:],  # no such trustee
        (replace(commitments[0], index=True),) + commitments[1:],
        (replace(commitments[0], coefficients=commitments[0].coefficients[:1]),) + commitments[1:],
        (None,) + commitments,
        None,
    ]
    for case in cases:
        report = audit_election(replace(b.transcript, dkg_commitments=case))
        assert failed(report) == ("ceremony.commitments",), case
        assert report.election_key is None
        assert report.check("ceremony.keys").skipped  # type: ignore[union-attr]
        assert report.check("ballots.valid").skipped  # type: ignore[union-attr]
    # A commitment made for another election: its proof of knowledge is bound to that one.
    other = build(RANKED, SQUEEZE, nonce=bytes([3]) * 16)
    foreign = (other.transcript.dkg_commitments[0],) + commitments[1:]
    report = audit_election(replace(b.transcript, dkg_commitments=foreign))
    assert failed(report) == ("ceremony.commitments",)


def test_rogue_key_commitment_is_refused() -> None:
    # The last dealer publishes X - (the others' constant terms) so that the joint key is
    # its own key X.  It cannot prove knowledge of that constant term.
    b = ranked()
    commitments = b.transcript.dkg_commitments
    own = base_mul(hash_to_scalar("test/audit/rogue", b"1"))
    constant = own - commitments[0].coefficients[0] - commitments[1].coefficients[0]
    rogue = replace(commitments[2], coefficients=(constant,) + commitments[2].coefficients[1:])
    report = audit_election(replace(b.transcript, dkg_commitments=commitments[:2] + (rogue,)))
    assert failed(report) == ("ceremony.commitments",)


def test_bad_shares_message_fails_ceremony_shares() -> None:
    b = ranked()
    shares = b.transcript.dkg_shares
    box = shares[0].boxes[0]
    flipped = replace(box, ciphertext=bytes([box.ciphertext[0] ^ 1]) + box.ciphertext[1:])
    cases: list[Any] = [
        shares[:2],
        shares + (shares[1],),
        (replace(shares[0], dealer=2),) + shares[1:],
        (replace(shares[0], boxes=shares[0].boxes[::-1]),) + shares[1:],  # boxes in the wrong slots
        (replace(shares[0], boxes=(flipped,) + shares[0].boxes[1:]),) + shares[1:],
        (replace(shares[0], boxes=shares[0].boxes[:1]),) + shares[1:],
        ("shares",) + shares,
        None,
    ]
    for case in cases:
        report = audit_election(replace(b.transcript, dkg_shares=case))
        # The key follows from the commitments, so everything after still checks out.
        assert failed(report) == ("ceremony.shares",), case


def test_any_complaint_fails_ceremony_complaints() -> None:
    b = ranked()
    # Trustee 2 "complains" about a good share from trustee 1 (and so publishes it).
    false_complaint = make_complaint(
        b.election_id, 2, 1, b.transport_secrets[1], b.transcript.dkg_shares[0].boxes[0]
    )
    report = audit_election(replace(b.transcript, dkg_complaints=(false_complaint,)))
    assert failed(report) == ("ceremony.complaints",)
    check = report.check("ceremony.complaints")
    assert check is not None and "against the complainer" in check.detail
    # A complaint nobody can judge (its proof is for another slot) is no better.
    unjudgeable = replace(false_complaint, dealer=3)
    report = audit_election(replace(b.transcript, dkg_complaints=(unjudgeable,)))
    assert failed(report) == ("ceremony.complaints",)
    check = report.check("ceremony.complaints")
    assert check is not None and "cannot be judged" in check.detail
    for junk in ((None,), (replace(false_complaint, dealer=True),), None):
        weird: Any = junk
        report = audit_election(replace(b.transcript, dkg_complaints=weird))
        assert failed(report) == ("ceremony.complaints",)


def test_a_dealer_who_sealed_a_wrong_share_is_caught_by_the_complaint() -> None:
    b = ranked()
    shares = b.transcript.dkg_shares
    # Dealer 1 seals garbage to trustee 2, correctly formed for that slot.
    from medivote.protocol.dkg import share_context

    bad_box = kem.seal(
        b.config.trustees[1].transport_key, bytes(32), share_context(b.election_id, 1, 2)
    )
    dishonest = replace(shares[0], boxes=(bad_box,) + shares[0].boxes[1:])
    complaint = make_complaint(b.election_id, 2, 1, b.transport_secrets[1], bad_box)
    transcript = replace(
        b.transcript, dkg_shares=(dishonest,) + shares[1:], dkg_complaints=(complaint,)
    )
    report = audit_election(transcript)
    assert failed(report) == ("ceremony.complaints",)
    check = report.check("ceremony.complaints")
    assert check is not None and "against the dealer" in check.detail
    # Without the complaint the public data cannot show it: only the recipient can.
    silent = replace(transcript, dkg_complaints=())
    assert audit_election(silent).ok


# -- the definition ------------------------------------------------------------------


def test_invalid_definition_stops_everything() -> None:
    b = ranked()
    for change in ({"threshold": 0}, {"candidates": ("Ada",)}, {"ring_size": 1}, {"tally_rule": "x"}):
        report = audit_election(replace(b.transcript, election=replace(b.config, **change)))
        assert failed(report) == ("definition.valid",), change
        assert report.election_id is None and report.recomputed is None
        assert all(c.skipped for c in report.checks[1:]) and len(report.checks) > 5
    for junk in (None, 5, "election", b.config.to_obj()):
        weird: Any = junk
        report = audit_election(replace(b.transcript, election=weird))
        assert failed(report) == ("definition.valid",)


def test_changed_definition_is_another_election() -> None:
    b = ranked()
    # One candidate renamed: a valid definition, but nothing in the transcript is bound to it.
    renamed = replace(b.config, candidates=("Ada", "Grace", "Linux"))
    report = audit_election(replace(b.transcript, election=renamed))
    names = failed(report)
    assert names[:2] == ("definition.binding", "ceremony.commitments")
    assert "roll.entries" in names
    assert not report.ok


def test_tally_rule_cannot_be_swapped_after_the_fact() -> None:
    b = pairwise()
    # The same election "with" another rule has another id.
    report = audit_election(replace(b.transcript, election=replace(b.config, tally_rule="borda")))
    assert "definition.binding" in failed(report)


# -- spoiled ballots, empty elections, ties -------------------------------------------


def spoiled_ballot(
    election_id: bytes, election_key: Point, rings: Any, voter: VoterKey, plaintext: bytes
) -> RankedBallot:
    """A ring-signed ballot whose box holds ``plaintext`` instead of a ranking."""
    index = ring_of(rings, voter.public)
    image = voter.key_image(election_id)
    box = kem.seal(election_key, plaintext, ballot_context(election_id, image))
    digest = hash_obj(
        "medivote/ballot/ranked/digest",
        {"box": box.to_obj(), "election_id": to_hex(election_id), "ring_index": index},
    )
    signature = lsag.sign(digest, rings[index], voter.secret, election_id)
    return RankedBallot(election_id=election_id, ring_index=index, box=box, signature=signature)


@lru_cache(maxsize=None)
def with_spoiled() -> Built:
    # Seven registered voters; five vote properly, two spoil their ballots.
    def spoil(
        config: ElectionConfig, election_key: Point, rings: Any, voters: Sequence[VoterKey]
    ) -> Sequence[Any]:
        truncated = encode_ranking((0,), 3)  # incomplete, and this election forbids truncation
        garbage = kem.pad(b"\x07\x07\x07", 5)  # candidate 7 three times
        election_id = config.election_id
        return (
            spoiled_ballot(election_id, election_key, rings, voters[5], truncated),
            spoiled_ballot(election_id, election_key, rings, voters[6], garbage),
        )

    return build(RANKED, SQUEEZE, extra_voters=2, extra_ballots=spoil)


def test_spoiled_ballots_are_counted_and_not_tallied() -> None:
    b = with_spoiled()
    assert b.transcript.result is not None
    assert (b.transcript.result.ballots, b.transcript.result.spoiled) == (7, 2)
    report = audit_election(b.transcript)
    assert report.ok, report.summary()
    assert report.recomputed is not None
    assert (report.recomputed.ballots, report.recomputed.spoiled) == (7, 2)
    assert report.recomputed.pairwise == ((0, 2, 3), (3, 0, 3), (2, 2, 0))
    check = report.check("result.open")
    assert check is not None and "5 rankings, 2 spoiled" in check.detail
    # A chain that hides the spoiled ballots, or calls a good one spoiled, is caught.
    assert failed(audit_election(with_result(b, spoiled=0))) == ("result.counts",)
    assert failed(audit_election(with_result(b, spoiled=3))) == ("result.counts",)
    assert failed(audit_election(with_result(b, ballots=5, spoiled=0))) == ("result.counts",)


@BOTH
def test_election_without_ballots(mode: str) -> None:
    b = build(mode, (), extra_voters=4)
    assert b.transcript.ballots == () and len(b.bases) == 1  # the tie-break base only
    assert b.transcript.result is not None and b.transcript.result.winner is None
    report = audit_election(b.transcript)
    assert report.ok, report.summary()
    assert report.recomputed is not None and report.recomputed.winner is None
    assert failed(audit_election(with_result(b, winner=0))) == ("result.winner",)
    assert failed(audit_election(with_result(b, ballots=1))) == ("result.counts",)


def test_exact_tie_is_decided_by_the_recomputed_seed() -> None:
    b = build(PAIRWISE, ((0, 1, 2), (1, 0, 2)), extra_voters=2, tally_rule="borda")
    report = audit_election(b.transcript)
    assert report.ok, report.summary()
    check = report.check("result.tally")
    assert check is not None and "a tie was broken by the seed" in check.detail
    assert report.recomputed is not None and b.transcript.result is not None
    winner = report.recomputed.winner
    assert winner in (0, 1)
    # Announcing the other tied candidate, with or without a seed to match, fails.
    assert failed(audit_election(with_result(b, winner=1 - winner))) == ("result.winner",)
    seed = b.transcript.result.tie_seed
    other_seed = next(
        s
        for s in (bytes([k]) * 32 for k in range(1, 50))
        if tally("borda", 3, pairwise=b.transcript.result.pairwise, tie_seed=s).winner != winner
    )
    assert other_seed != seed
    report = audit_election(with_result(b, winner=1 - winner, tie_seed=other_seed))
    assert failed(report) == ("result.tie_seed", "result.winner")


def test_one_trustee_and_threshold_three_of_three() -> None:
    solo = build(RANKED, SQUEEZE[:3], n_trustees=1, threshold=1, deciding=(1,), extra_voters=1)
    assert audit_election(solo.transcript).ok
    full = build(PAIRWISE, PAIRWISE_VOTES[:2], threshold=3, deciding=(1, 2, 3), extra_voters=1)
    report = audit_election(full.transcript)
    assert report.ok, report.summary()
    two = tuple(x for x in full.transcript.decryption_batches if x.trustee != 2)
    assert failed(audit_election(replace(full.transcript, decryption_batches=two))) == (
        "decryption.threshold",
    )


# -- the voter's check ---------------------------------------------------------------


@BOTH
def test_find_ballot(mode: str) -> None:
    b = built(mode)
    for position, voter in enumerate(b.voters[: len(b.transcript.ballots)]):
        assert find_ballot(b.transcript, voter.key_image(b.election_id)) == position
    assert find_ballot(b.transcript, voter_key(77).key_image(b.election_id)) is None
    # The key image of the same voter in another election is another point.
    assert find_ballot(b.transcript, b.voters[0].key_image(b"\x02" * 32)) is None
    dropped = replace(b.transcript, ballots=b.transcript.ballots[1:])
    assert find_ballot(dropped, b.voters[0].key_image(b.election_id)) is None
    assert find_ballot(dropped, b.voters[1].key_image(b.election_id)) == 0
    twice = replace(b.transcript, ballots=b.transcript.ballots + b.transcript.ballots[:1])
    assert find_ballot(twice, b.voters[0].key_image(b.election_id)) == 0


def test_find_ballot_never_raises() -> None:
    b = ranked()
    image = b.voters[0].key_image(b.election_id)
    junk: list[Any] = [None, 5, "x", b"\x02" * 33, image.to_hex(), Point.infinity(), True]
    for value in junk:
        assert find_ballot(b.transcript, value) is None
        assert find_ballot(value, image) is None
    weird: Any = (None, 5, object(), b.transcript.ballots[0])
    assert find_ballot(replace(b.transcript, ballots=weird), image) == 3
    not_a_sequence: Any = 7
    assert find_ballot(replace(b.transcript, ballots=not_a_sequence), image) is None


# -- hostile transcripts never raise --------------------------------------------------

_JUNK: tuple[Any, ...] = (None, True, 0, -1, 2**70, "text", b"bytes", 1.5, (), [], {}, (None,), ("x", 5, None))
_FIELDS = (
    "election",
    "dkg_commitments",
    "dkg_shares",
    "dkg_complaints",
    "roll",
    "ballots",
    "decryption_batches",
    "result",
)


def junk_field(b: Built, field: str, junk: Any) -> None:
    honest = getattr(b.transcript, field)
    if junk == honest or (field == "result" and junk is None):
        return
    report = audit_election(replace(b.transcript, **{field: junk}))
    assert isinstance(report, AuditReport)
    if field == "dkg_complaints" and junk in ((), []):
        assert report.ok  # no complaints is the honest state
        return
    assert not report.ok, (field, junk)
    assert report.verdict == VERDICT_FAILED, (field, junk, report.summary())
    assert not any(check.name.endswith(".error") for check in report.checks), report.summary()
    assert report.summary() and canonical_bytes(report.to_obj())


@pytest.mark.parametrize("field", _FIELDS)
def test_junk_in_any_field_gives_a_report_and_never_a_pass(field: str) -> None:
    for junk in (None, 5, "text", (None,), ("x", 5, None)):
        junk_field(ranked(), field, junk)
    junk_field(pairwise(), field, (None,))


@pytest.mark.slow
@pytest.mark.parametrize("field", _FIELDS)
def test_junk_in_any_field_every_kind_both_modes(field: str) -> None:
    for b in (ranked(), pairwise()):
        for junk in _JUNK:
            junk_field(b, field, junk)


def test_things_that_are_not_transcripts() -> None:
    for junk in (None, 5, "transcript", {}, ranked().transcript.to_obj(), object()):
        weird: Any = junk
        report = audit_election(weird)
        assert failed(report) == ("definition.valid",)


def test_hostile_objects_inside_messages() -> None:
    b = ranked()
    ballot = b.transcript.ballots[0]
    batch = b.transcript.decryption_batches[-1]
    hostile_ballots: list[Any] = [
        replace(ballot, signature=None),
        replace(ballot, box=None),
        replace(ballot, election_id=None),
        replace(ballot, signature=replace(ballot.signature, key_image=Point.infinity())),
        replace(ballot, signature=replace(ballot.signature, responses=())),
        replace(ballot, box=replace(ballot.box, ephemeral=Point.infinity())),
        replace(ballot, box=replace(ballot.box, ciphertext=b"")),
        b.transcript.dkg_commitments[0],
    ]
    for hostile in hostile_ballots:
        report = audit_election(replace(b.transcript, ballots=(hostile,) + b.transcript.ballots[1:]))
        assert report.verdict == VERDICT_FAILED
        assert "ballots.valid" in report.failed_names(), hostile
        assert not any(check.name.endswith(".error") for check in report.checks)
    hostile_batches: list[Any] = [
        replace(batch, proof=None),
        replace(batch, points=(Point.infinity(),) * len(batch.points)),
        replace(batch, points=(None,) * len(batch.points)),
        replace(batch, points=batch.points + batch.points),
    ]
    for hostile in hostile_batches:
        report = audit_election(with_batch(b, -1, hostile))
        assert failed(report) == ("decryption.batches",), hostile
    result = b.transcript.result
    assert result is not None
    weird_result: Any = replace(result, rule=5, winner=[1], ballots="5", spoiled=None, pairwise=7, tie_seed=3)
    report = audit_election(replace(b.transcript, result=weird_result))
    assert failed(report) == (
        "result.rule", "result.tie_seed", "result.counts", "result.pairwise", "result.winner"
    )


def test_an_unexpected_exception_is_a_failed_check(monkeypatch: pytest.MonkeyPatch) -> None:
    # Should a layer below ever raise where it promises not to, the audit still returns,
    # and reports a failure rather than a pass.
    import medivote.audit.election_audit as module

    def explode(*_: Any, **__: Any) -> bool:
        raise ZeroDivisionError("bug below")

    monkeypatch.setattr(module, "verify_ranked_ballot", explode)
    report = audit_election(ranked().transcript)
    assert report.verdict == VERDICT_FAILED
    assert failed(report) == ("ballots.error",)
    assert report.recomputed is None
    assert VERDICT_VERIFIED not in report.summary().splitlines()[0]


def test_hostile_objects_inside_ceremony_and_roll_messages() -> None:
    b = ranked()
    commitment = b.transcript.dkg_commitments[0]
    hostile_commitments: list[Any] = [
        replace(commitment, proof=None),
        replace(commitment, coefficients=None),
        replace(commitment, coefficients=(None, None)),
        replace(commitment, coefficients=(Point.infinity(),) * 2),
        replace(commitment, index=[1]),
        replace(commitment, proof=replace(commitment.proof, s=N)),
        replace(commitment, proof=replace(commitment.proof, c=-1)),
    ]
    for hostile in hostile_commitments:
        changed = (hostile,) + b.transcript.dkg_commitments[1:]
        report = audit_election(replace(b.transcript, dkg_commitments=changed))
        assert failed(report) == ("ceremony.commitments",), hostile
    shares = b.transcript.dkg_shares[0]
    hostile_shares: list[Any] = [
        replace(shares, boxes=None),
        replace(shares, boxes=(None, None)),
        replace(shares, boxes=list(shares.boxes)),
        replace(shares, dealer={}),
        replace(shares, boxes=(replace(shares.boxes[0], proof=None),) + shares.boxes[1:]),
        replace(shares, boxes=(replace(shares.boxes[0], ephemeral=Point.infinity()),) + shares.boxes[1:]),
    ]
    for hostile in hostile_shares:
        changed = (hostile,) + b.transcript.dkg_shares[1:]
        report = audit_election(replace(b.transcript, dkg_shares=changed))
        assert failed(report) == ("ceremony.shares",), hostile
    complaint = make_complaint(
        b.election_id, 2, 1, b.transport_secrets[1], b.transcript.dkg_shares[0].boxes[0]
    )
    hostile_complaints: list[Any] = [
        replace(complaint, shared=None),
        replace(complaint, proof=None),
        replace(complaint, complainer=None),
        replace(complaint, complainer=2**70),
        replace(complaint, dealer=[]),
    ]
    for hostile in hostile_complaints:
        report = audit_election(replace(b.transcript, dkg_complaints=(hostile,)))
        assert failed(report) == ("ceremony.complaints",), hostile
    entry = b.transcript.roll[0]
    hostile_entries: list[Any] = [
        replace(entry, proof=None),
        replace(entry, proof=replace(entry.proof, s=N)),
        replace(entry, proof=replace(entry.proof, c="c")),
    ]
    for hostile in hostile_entries:
        report = audit_election(replace(b.transcript, roll=(hostile,) + b.transcript.roll[1:]))
        assert failed(report) == ("roll.entries",), hostile
    for hostile in (replace(entry, public=None), replace(entry, public=Point.infinity())):
        report = audit_election(replace(b.transcript, roll=(hostile,) + b.transcript.roll[1:]))
        assert failed(report) == ("roll.entries",), hostile
        assert report.check("roll.rings").skipped  # type: ignore[union-attr]
