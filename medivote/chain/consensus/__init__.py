"""Byzantine fault tolerant consensus: the Tendermint algorithm as a pure state machine.

``core``       the algorithm (one :class:`ConsensusCore` per height)
``messages``   proposals and votes, strict decoding, signatures
``evidence``   proof that a validator signed two conflicting votes or proposals
``signguard``  durable double-sign protection
``wal``        the write-ahead log that lets a validator keep its lock over a restart
``app``        the interface to the application that defines values
``sim``        a deterministic network simulator with Byzantine adversaries (for tests)
"""

from .app import ConsensusApp
from .core import (
    Action,
    Broadcast,
    ConsensusCore,
    Decide,
    Decision,
    ScheduleTimeout,
    Timeout,
    TimeoutConfig,
)
from .evidence import (
    DuplicateProposalEvidence,
    DuplicateVoteEvidence,
    Evidence,
    evidence_from_obj,
    evidence_to_obj,
    offence,
    verify_evidence,
)
from .messages import (
    Message,
    Proposal,
    ProposalHeader,
    Vote,
    sign_proposal,
    sign_vote,
    verify_proposal,
    verify_proposal_header,
    verify_vote,
)
from .signguard import SignGuard, SignRecord
from .wal import WriteAheadLog

__all__ = [
    "Action",
    "Broadcast",
    "ConsensusApp",
    "ConsensusCore",
    "Decide",
    "Decision",
    "DuplicateProposalEvidence",
    "DuplicateVoteEvidence",
    "Evidence",
    "Message",
    "Proposal",
    "ProposalHeader",
    "ScheduleTimeout",
    "SignGuard",
    "SignRecord",
    "Timeout",
    "TimeoutConfig",
    "Vote",
    "WriteAheadLog",
    "evidence_from_obj",
    "evidence_to_obj",
    "offence",
    "sign_proposal",
    "sign_vote",
    "verify_evidence",
    "verify_proposal",
    "verify_proposal_header",
    "verify_vote",
]
