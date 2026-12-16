"""The interface between consensus and the application that defines values.

Consensus treats a value as opaque bytes.  The application (the block layer)
builds values, names them with a collision-resistant 32-byte id and decides
whether a value is acceptable.  All three functions must be deterministic:
honest validators have to agree on the id and the validity of the same bytes.

The decided value and its commit are handed back to the caller as a
``Decide`` action; consensus never calls the application to commit.
"""

from __future__ import annotations

from typing import Optional, Protocol


class ConsensusApp(Protocol):
    def make_value(self, height: int, round_: int) -> bytes:
        """Build the value this node proposes for ``(height, round_)``."""
        ...

    def value_id(self, value: bytes) -> Optional[bytes]:
        """The 32-byte id of ``value``, or ``None`` if the bytes are malformed."""
        ...

    def validate_value(self, height: int, round_: int, value: bytes) -> bool:
        """True iff ``value`` may be decided at ``height``.

        A value that was valid when first proposed is proposed again unchanged
        in later rounds, so validity must not depend on ``round_`` in a way
        that rejects such a re-proposal.
        """
        ...
