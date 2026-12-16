"""Builders that return a ready transaction for every election transaction type.

Clients and tests use these and never hand-build a payload.  The payload
shapes are documented in ``docs/TRANSACTIONS.md``.  A builder checks only
what it needs to build the transaction; whether the chain accepts it is
decided by the handlers.
"""

from __future__ import annotations

from typing import Sequence

from ..chain.tx import Tx, signed_tx, unsigned_tx
from ..crypto.sigs import SigningKey
from ..crypto.threshold import DkgCommitment, PartialDecryption
from ..errors import ValidationError
from ..protocol.ballot import RankedBallot
from ..protocol.decryption import DecryptionBatch
from ..protocol.dkg import COMMIT_HASH_BYTES, COMMIT_SALT_BYTES, DkgComplaint, DkgShares
from ..protocol.election import ElectionConfig
from ..protocol.pairwise import PairwiseBallot
from ..protocol.roll import RollEntry
from . import schema
from .schema import MAX_ROLL_ADD, check_id


def election_create(config: ElectionConfig, admin_key: SigningKey) -> Tx:
    """``election_create``: the definition, signed by a genesis administrator."""
    if not isinstance(config, ElectionConfig):
        raise ValidationError("not an election definition")
    return signed_tx(config.chain_id, schema.TX_ELECTION_CREATE, {"config": config.to_obj()}, admin_key)


def dkg_precommit(chain_id: str, election_id: bytes, commitment_hash: bytes, trustee_key: SigningKey) -> Tx:
    """``dkg_precommit``: the hash of a trustee's commitment and salt (``TrusteeSession.commit_hash``)."""
    if not isinstance(commitment_hash, bytes) or len(commitment_hash) != COMMIT_HASH_BYTES:
        raise ValidationError(f"a commitment hash is {COMMIT_HASH_BYTES} bytes")
    payload = {"commitment_hash": commitment_hash.hex(), "election_id": check_id(election_id).hex()}
    return signed_tx(chain_id, schema.TX_DKG_PRECOMMIT, payload, trustee_key)


def dkg_commit(
    chain_id: str, election_id: bytes, commitment: DkgCommitment, salt: bytes, trustee_key: SigningKey
) -> Tx:
    """``dkg_commit``: a trustee's own commitment and the salt that opens its hash, signed with its ``sign_key``."""
    if not isinstance(commitment, DkgCommitment):
        raise ValidationError("not a DKG commitment")
    if not isinstance(salt, bytes) or len(salt) != COMMIT_SALT_BYTES:
        raise ValidationError(f"a commitment salt is {COMMIT_SALT_BYTES} bytes")
    payload = {
        "commitment": commitment.to_obj(),
        "election_id": check_id(election_id).hex(),
        "salt": salt.hex(),
    }
    return signed_tx(chain_id, schema.TX_DKG_COMMIT, payload, trustee_key)


def dkg_shares(chain_id: str, election_id: bytes, shares: DkgShares, trustee_key: SigningKey) -> Tx:
    """``dkg_shares``: a dealer's sealed shares, signed with its ``sign_key``."""
    if not isinstance(shares, DkgShares):
        raise ValidationError("not a DKG shares message")
    payload = {"election_id": check_id(election_id).hex(), "shares": shares.to_obj()}
    return signed_tx(chain_id, schema.TX_DKG_SHARES, payload, trustee_key)


def dkg_complaint(chain_id: str, election_id: bytes, complaint: DkgComplaint, trustee_key: SigningKey) -> Tx:
    """``dkg_complaint``: a complaint, signed by the complainer.  It aborts the election."""
    if not isinstance(complaint, DkgComplaint):
        raise ValidationError("not a DKG complaint")
    payload = {"complaint": complaint.to_obj(), "election_id": check_id(election_id).hex()}
    return signed_tx(chain_id, schema.TX_DKG_COMPLAINT, payload, trustee_key)


def dkg_ready(chain_id: str, election_id: bytes, proof: PartialDecryption, trustee_key: SigningKey) -> Tx:
    """``dkg_ready``: "I hold my share", with the proof (``TrusteeSession.ready_proof()``)."""
    if not isinstance(proof, PartialDecryption):
        raise ValidationError("not a proof of a share")
    payload = {"election_id": check_id(election_id).hex(), "proof": proof.to_obj()}
    return signed_tx(chain_id, schema.TX_DKG_READY, payload, trustee_key)


def roll_add(
    chain_id: str, election_id: bytes, entries: Sequence[RollEntry], registrar_key: SigningKey
) -> Tx:
    """``roll_add``: 1 to 200 roll entries, signed by the registrar."""
    if not isinstance(entries, (list, tuple)) or not 1 <= len(entries) <= MAX_ROLL_ADD:
        raise ValidationError(f"a roll_add carries between 1 and {MAX_ROLL_ADD} entries")
    if not all(isinstance(entry, RollEntry) for entry in entries):
        raise ValidationError("not a roll entry")
    payload = {
        "election_id": check_id(election_id).hex(),
        "entries": [entry.to_obj() for entry in entries],
    }
    return signed_tx(chain_id, schema.TX_ROLL_ADD, payload, registrar_key)


def roll_seal(
    chain_id: str, election_id: bytes, digest: bytes, count: int, registrar_key: SigningKey
) -> Tx:
    """``roll_seal``: the digest (``protocol.roll.roll_digest``) and size of the roll being sealed."""
    if not isinstance(digest, bytes) or len(digest) != 32:
        raise ValidationError("a roll digest is 32 bytes")
    if not schema.is_int(count, 0, schema.MAX_ROLL_KEYS):
        raise ValidationError("count out of range")
    payload = {"count": count, "digest": digest.hex(), "election_id": check_id(election_id).hex()}
    return signed_tx(chain_id, schema.TX_ROLL_SEAL, payload, registrar_key)


def ring_seed_share(
    chain_id: str, election_id: bytes, partial: PartialDecryption, trustee_key: SigningKey
) -> Tx:
    """``ring_seed_share``: a trustee's part of the ring seed (``TrusteeSession.ring_seed_share(digest)``)."""
    if not isinstance(partial, PartialDecryption):
        raise ValidationError("not a part of a ring seed")
    payload = {"election_id": check_id(election_id).hex(), "partial": partial.to_obj()}
    return signed_tx(chain_id, schema.TX_RING_SEED_SHARE, payload, trustee_key)


def ballot_cast(chain_id: str, ballot: RankedBallot | PairwiseBallot) -> Tx:
    """``ballot_cast``: an anonymous ballot.  Unsigned: the ballot authenticates itself."""
    if not isinstance(ballot, (RankedBallot, PairwiseBallot)):
        raise ValidationError("not a ballot")
    payload = {"ballot": ballot.to_obj(), "election_id": check_id(ballot.election_id).hex()}
    return unsigned_tx(chain_id, schema.TX_BALLOT_CAST, payload)


def decrypt_share(chain_id: str, election_id: bytes, batch: DecryptionBatch, trustee_key: SigningKey) -> Tx:
    """``decrypt_share``: a trustee's decryption batch, signed with its ``sign_key``."""
    if not isinstance(batch, DecryptionBatch):
        raise ValidationError("not a decryption batch")
    payload = {"batch": batch.to_obj(), "election_id": check_id(election_id).hex()}
    return signed_tx(chain_id, schema.TX_DECRYPT_SHARE, payload, trustee_key)
