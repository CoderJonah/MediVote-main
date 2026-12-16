"""The independent election audit: recompute a result from the public transcript.

    chain_audit      :class:`ChainTranscript` (blocks, commits, two state proofs) and
                     :func:`audit_chain`, which re-checks the chain itself and then
                     one election in it; what ``medivote audit verify`` runs
    transcript       :class:`ElectionTranscript`, the public record of one election
                     as a plain data object with a strict wire format
    election_audit   :func:`audit_election`, which recomputes everything from a
                     transcript and reports every check with a reason, and
                     :func:`find_ballot`, a voter's look-up by key image

Nothing here imports from ``medivote.chain`` or ``medivote.election``: the
audit is a second, independent computation built on the protocol and tally
layers only.
"""

from .chain_audit import (
    CHAIN_TRANSCRIPT_VERSION,
    ChainAuditReport,
    ChainTranscript,
    audit_chain,
)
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
from .transcript import (
    TRANSCRIPT_VERSION,
    TRANSCRIPT_VERSION_SEEDED,
    AnnouncedResult,
    Ballot,
    ElectionTranscript,
)

__all__ = [
    "AnnouncedResult",
    "AuditCheck",
    "AuditParams",
    "AuditReport",
    "Ballot",
    "CHAIN_TRANSCRIPT_VERSION",
    "ChainAuditReport",
    "ChainTranscript",
    "DEFAULT_BALLOTS_DIGEST_TAG",
    "DEFAULT_TIE_BASE_TAG",
    "DEFAULT_TIE_SEED_TAG",
    "ElectionTranscript",
    "TRANSCRIPT_VERSION",
    "TRANSCRIPT_VERSION_SEEDED",
    "VERDICT_FAILED",
    "VERDICT_INCOMPLETE",
    "VERDICT_VERIFIED",
    "audit_chain",
    "audit_election",
    "ballots_digest",
    "find_ballot",
    "tie_break_base",
    "tie_seed_from_point",
]
