"""Byzantine fault tolerant consensus: the Tendermint algorithm as a pure state machine.

``core``       the algorithm (one :class:`ConsensusCore` per height)
``messages``   proposals and votes, strict decoding, signatures
``evidence``   proof that a validator signed two conflicting votes
``signguard``  durable double-sign protection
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
from .evidence import DuplicateVoteEvidence, verify_evidence
from .messages import (
    Message,
    Proposal,
    Vote,
    sign_proposal,
    sign_vote,
    verify_proposal,
    verify_vote,
)
from .signguard import SignGuard, SignRecord

__all__ = [
    "Action",
    "Broadcast",
    "ConsensusApp",
    "ConsensusCore",
    "Decide",
    "Decision",
    "DuplicateVoteEvidence",
    "Message",
    "Proposal",
    "ScheduleTimeout",
    "SignGuard",
    "SignRecord",
    "Timeout",
    "TimeoutConfig",
    "Vote",
    "sign_proposal",
    "sign_vote",
    "verify_evidence",
    "verify_proposal",
    "verify_vote",
]
