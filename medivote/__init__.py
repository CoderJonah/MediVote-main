"""MediVote: a verifiable, anonymous, ranked-choice voting blockchain.

The package is layered; lower layers never import higher ones:

    codec, errors        canonical encoding, hashing, exception types
    crypto               group arithmetic, zero-knowledge proofs, threshold encryption
    tally                ranked-choice and Condorcet tally rules (pure functions)
    protocol             election configuration, ballots, trustee ceremonies
    chain                transactions, blocks, state machine, consensus, storage
    backup               snapshots, encrypted backups, restore
    node                 networking and the HTTP API

See docs/ARCHITECTURE.md for the protocol and docs/THREAT_MODEL.md for what
this software does and does not protect against.
"""

__version__ = "2.0.0.dev0"
