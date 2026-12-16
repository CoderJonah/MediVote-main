"""The independent election audit: recompute a result from the public transcript.

    transcript       :class:`ElectionTranscript`, the public record of one election
                     as a plain data object with a strict wire format
    election_audit   :func:`audit_election`, which recomputes everything from a
                     transcript and reports every check with a reason, and
                     :func:`find_ballot`, a voter's look-up by key image

Nothing here imports from ``medivote.chain``: the audit is a second,
independent computation built on the protocol and tally layers only.
"""

from .election_audit import (
    DEFAULT_BALLOTS_DIGEST_TAG,
    DEFAULT_TIE_BASE_TAG,
    DEFAULT_TIE_SEED_TAG,
    VERDICT_FAILED,
    VERDICT_INCOMPLETE,
    VERDICT_VERIFIED,
    AuditCheck,
    AuditParams,
    AuditReport,
    audit_election,
    ballots_digest,
    find_ballot,
    tie_break_base,
    tie_seed_from_point,
)
from .transcript import TRANSCRIPT_VERSION, AnnouncedResult, Ballot, ElectionTranscript

__all__ = [
    "AnnouncedResult",
    "AuditCheck",
    "AuditParams",
    "AuditReport",
    "Ballot",
    "DEFAULT_BALLOTS_DIGEST_TAG",
    "DEFAULT_TIE_BASE_TAG",
    "DEFAULT_TIE_SEED_TAG",
    "ElectionTranscript",
    "TRANSCRIPT_VERSION",
    "VERDICT_FAILED",
    "VERDICT_INCOMPLETE",
    "VERDICT_VERIFIED",
    "audit_election",
    "ballots_digest",
    "find_ballot",
    "tie_break_base",
    "tie_seed_from_point",
]
