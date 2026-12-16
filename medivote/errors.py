"""Exception hierarchy shared by every MediVote layer.

Verification functions return ``False`` for an invalid proof or signature and
raise only for malformed input (wrong types, undecodable bytes).  Code that
changes state raises a subclass of :class:`MediVoteError` and must leave the
state untouched when it does.
"""

from __future__ import annotations


class MediVoteError(Exception):
    """Base class for every error raised by this package."""


class EncodingError(MediVoteError):
    """Input is not canonically encoded or cannot be decoded."""


class CryptoError(MediVoteError):
    """A cryptographic operation was given invalid parameters."""


class InvalidPoint(CryptoError):
    """Bytes do not decode to a valid, canonical group element."""


class InvalidProof(CryptoError):
    """A proof or signature failed verification where failure is fatal."""


class ValidationError(MediVoteError):
    """A transaction, ballot or configuration breaks a protocol rule."""


class TallyError(MediVoteError):
    """A tally could not be computed from the given ballots or rule."""


class ChainError(MediVoteError):
    """A block or chain is invalid, or a state transition was rejected."""


class ConsensusError(ChainError):
    """A consensus message is invalid or a safety rule would be broken."""


class StorageError(MediVoteError):
    """Persistent data is missing, corrupt, or could not be written safely."""


class BackupError(MediVoteError):
    """A backup could not be created, verified or restored."""
