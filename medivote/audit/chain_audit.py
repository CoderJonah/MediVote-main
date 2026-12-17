"""Audit one election from the chain's public record: blocks, commits and the genesis file.

:func:`audit_chain` takes a :class:`ChainTranscript` (every block from height
1 to the block that finished the election, each with the commit that made it
final, plus two proofs of what the chain's state says) and the genesis
document, and re-checks everything without trusting whoever exported it:

``chain.*``       the blocks are the chain the genesis validators signed
``record.*``      the election's transactions in those blocks decode and were
                  sent by who may send them
``ceremony.*``    commit-then-reveal, proofs of knowledge, the election key,
                  the proofs of the shares
``roll.*``        proofs of possession, no key twice, the sealed digest and count
``ring.*``        the parts of the ring seed, the seed, (``roll.rings``) the rings
``ballots.*``     signatures, key images, proofs, the voting window, the count
``decryption.*``  every share's proof, the threshold, the combination
``result.*``      the recount under the election's rule, the tie-break seed,
                  and every number the chain published
``outcome.*``     how the election ended (tallied, or failed for which reason)

Independence
------------
Nothing here imports ``medivote.chain`` or ``medivote.election``.  The block
hash, the commit rule (strictly more than two thirds of the genesis voting
power, signatures in key order, for exactly this block), the transaction
root, the transaction signature, the genesis hash and the state proof are
written out again below with this module's own copies of the tags; only the
primitives are shared (``codec.tagged_hash``, ``crypto.merkle``,
``crypto.sigs``).  The validator set of a chain never changes (every header
must carry the genesis set's hash), so there are no set changes to follow.

What is *not* derived from the blocks: the published result and the
election's record (``election/<id>/result`` and ``election/<id>/meta``) live
in the chain's state, not in a transaction.  The transcript carries each
with a Merkle proof under the ``state_root`` of its last block, which the
validators signed; the audit verifies the proofs and then compares every
published number with its own recount.

A failed or abandoned election
------------------------------
The audit replays the election's timeline (what was on the chain at the end
of every block, the opening and closing times, the three deadlines counted
in blocks) and says how the election must have ended.  For an election that
failed it reports ``outcome.status`` as "failed for reason X at height H",
compares that with the chain's record, and does not re-verify the messages
of the unfinished steps (nothing was counted).

Never raises: :func:`audit_chain` returns a report for any arguments.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from ..codec import canonical_bytes, canonical_loads, from_hex, tagged_hash, to_hex
from ..crypto import sigs
from ..crypto.merkle import merkle_root, verify_merkle_proof
from ..crypto.threshold import DkgCommitment, PartialDecryption
from ..errors import MediVoteError, ValidationError
from ..protocol.ballot import RankedBallot
from ..protocol.decryption import DecryptionBatch
from ..protocol.dkg import DkgComplaint, DkgShares, judge_complaint
from ..protocol.election import MODE_ENCRYPTED_RANKING, ElectionConfig
from ..protocol.pairwise import PairwiseBallot, pairs
from ..protocol.roll import RollEntry
from . import election_audit as _ea
from .election_audit import (
    VERDICT_FAILED,
    VERDICT_INCOMPLETE,
    VERDICT_VERIFIED,
    AuditCheck,
    AuditParams,
)
from .transcript import AnnouncedResult, ElectionTranscript, partial_from_obj

CHAIN_TRANSCRIPT_VERSION = 2
#: Default size limit of :meth:`ChainTranscript.decode`.
DEFAULT_MAX_CHAIN_TRANSCRIPT_BYTES = 256 * 1024 * 1024
MAX_TRANSCRIPT_BLOCKS = 5_000_000

# -- what must match the chain, byte for byte (this module's own copies) -------------
TAG_HEADER = "medivote/block/header"
TAG_COMMIT = "medivote/block/commit"
TAG_GENESIS = "medivote/genesis"
TAG_VALIDATORS = "medivote/validators"
SIG_TAG_VOTE = "consensus/vote"
SIG_TAG_TX = "chain/tx"
VOTE_PRECOMMIT = "precommit"
#: The deadlines of an election in blocks.  The audit runs the timeline under these (or under
#: the ones its caller expects), never under what the chain's record claims they were.
DEFAULT_DEADLINES = {"ceremony": 43_200, "decryption": 302_400, "ring_seed": 43_200}
MAX_ROLL_ADD = 200

T_CREATE = "election_create"
T_PRECOMMIT = "dkg_precommit"
T_COMMIT = "dkg_commit"
T_SHARES = "dkg_shares"
T_COMPLAINT = "dkg_complaint"
T_READY = "dkg_ready"
T_ROLL_ADD = "roll_add"
T_ROLL_SEAL = "roll_seal"
T_SEED = "ring_seed_share"
T_BALLOT = "ballot_cast"
T_DECRYPT = "decrypt_share"
_PAYLOAD_KEYS: dict[str, frozenset[str]] = {
    T_PRECOMMIT: frozenset({"commitment_hash", "election_id"}),
    T_COMMIT: frozenset({"commitment", "election_id", "salt"}),
    T_SHARES: frozenset({"election_id", "shares"}),
    T_COMPLAINT: frozenset({"complaint", "election_id"}),
    T_READY: frozenset({"election_id", "proof"}),
    T_ROLL_ADD: frozenset({"election_id", "entries"}),
    T_ROLL_SEAL: frozenset({"count", "digest", "election_id"}),
    T_SEED: frozenset({"election_id", "partial"}),
    T_BALLOT: frozenset({"ballot", "election_id"}),
    T_DECRYPT: frozenset({"batch", "election_id"}),
}

STATUS_SETUP = "setup"
STATUS_CLOSED = "closed"
STATUS_TALLIED = "tallied"
STATUS_FAILED = "failed"

_HEADER_KEYS = frozenset(
    {
        "chain_id",
        "height",
        "last_commit_hash",
        "prev_hash",
        "proposer",
        "state_root",
        "time_ms",
        "tx_root",
        "validators_hash",
    }
)
_TX_KEYS = frozenset({"chain_id", "payload", "signature", "signer", "type"})
_TRANSCRIPT_KEYS = frozenset({"blocks", "election_id", "meta_proof", "result_proof", "version"})
_PROOF_KEYS = frozenset({"index", "key", "path", "size", "value"})
_MAX_SAFE_INT = 2**53 - 1


def _is_int(value: object, low: int = 0, high: int = _MAX_SAFE_INT) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and low <= value <= high


def _unhex(value: object, length: int) -> bytes | None:
    """Strict lower-case hex of exactly ``length`` bytes, or ``None``."""
    if not isinstance(value, str) or len(value) != 2 * length:
        return None
    try:
        return from_hex(value, length)
    except MediVoteError:
        return None


# -- the derivations, written out again ------------------------------------------------


def header_hash(header: dict[str, Any]) -> bytes:
    """The block hash: the tagged hash of the canonical header object."""
    return tagged_hash(TAG_HEADER, canonical_bytes(header))


def commit_hash(commit: dict[str, Any] | None) -> bytes:
    """What a header's ``last_commit_hash`` must be for the last commit in its block."""
    if commit is None:
        return tagged_hash(TAG_COMMIT, b"none")
    return tagged_hash(TAG_COMMIT, b"commit", canonical_bytes(commit))


def vote_sign_bytes(chain_id: str, height: int, round_: int, block_hash: bytes) -> bytes:
    """The bytes a validator signs to precommit ``block_hash`` at ``(height, round)``."""
    return canonical_bytes(
        {
            "block_hash": to_hex(block_hash),
            "chain_id": chain_id,
            "height": height,
            "round": round_,
            "type": VOTE_PRECOMMIT,
        }
    )


def tx_root(txs: list[dict[str, Any]]) -> bytes:
    """The Merkle root of the transactions' canonical encodings, in block order."""
    return merkle_root([canonical_bytes(tx) for tx in txs])


def tx_sign_bytes(tx: dict[str, Any]) -> bytes:
    """What the signer of a transaction signs: everything but the signature."""
    return canonical_bytes(
        {
            "chain_id": tx["chain_id"],
            "payload": tx["payload"],
            "signer": tx["signer"],
            "type": tx["type"],
        }
    )


def genesis_hash(genesis: dict[str, Any]) -> bytes:
    """``prev_hash`` of block 1: the tagged hash of the canonical genesis document."""
    return tagged_hash(TAG_GENESIS, canonical_bytes(genesis))


def validators_hash(validators: list[Any]) -> bytes:
    """What every header's ``validators_hash`` must be."""
    return tagged_hash(TAG_VALIDATORS, canonical_bytes(validators))


def has_quorum(power: int, total: int) -> bool:
    """Strictly more than two thirds of the total voting power."""
    return 3 * power > 2 * total


def state_key(election_id: bytes, what: str) -> str:
    """The state key of an election's ``meta`` or ``result``."""
    return f"election/{election_id.hex()}/{what}"


def verify_state_proof(proof: object, root: bytes, key: str) -> Any | None:
    """The value ``proof`` proves for ``key`` under the state root ``root``.

    Returns the decoded value wrapped in a one-item tuple, or ``None`` when
    the proof is malformed, is for another key or does not verify.
    """
    if not isinstance(proof, dict) or set(proof) != _PROOF_KEYS or proof["key"] != key:
        return None
    index, size, path, value_hex = proof["index"], proof["size"], proof["path"], proof["value"]
    if not _is_int(index) or not _is_int(size) or not isinstance(path, list) or len(path) > 64:
        return None
    if not isinstance(value_hex, str):
        return None
    try:
        value = from_hex(value_hex)
        siblings = [from_hex(item, 32) for item in path]
        decoded = canonical_loads(value)
        leaf = b"[" + canonical_bytes(key) + b"," + value + b"]"
    except MediVoteError:
        return None
    if not verify_merkle_proof(root, leaf, index, size, siblings):
        return None
    return (decoded,)


# -- the transcript --------------------------------------------------------------------


@dataclass(frozen=True)
class ChainTranscript:
    """The public record of a chain up to the end of one election.

    * ``election_id`` - the election to audit (32 bytes);
    * ``blocks`` - one ``{"block": {...}, "commit": {...}}`` per height from
      1, as plain JSON objects: the block (header, last commit, transactions)
      and the commit that made it final;
    * ``meta_proof``, ``result_proof`` - state proofs (``{"index", "key",
      "path", "size", "value"}``) of ``election/<id>/meta`` and
      ``election/<id>/result`` under the ``state_root`` of the last block, or
      ``None``.

    Decoding checks the outer shape only; :func:`audit_chain` checks the rest
    and never raises.  Wire format (version 2)::

        {"blocks": [{"block": {"header": {...}, "last_commit": null | {...}, "txs": [...]},
                     "commit": {...}}, ...],
         "election_id": hex64, "meta_proof": null | {...}, "result_proof": null | {...},
         "version": 2}
    """

    election_id: bytes
    blocks: tuple[dict[str, Any], ...]
    meta_proof: dict[str, Any] | None = None
    result_proof: dict[str, Any] | None = None

    def to_obj(self) -> dict[str, Any]:
        if not isinstance(self.election_id, bytes) or len(self.election_id) != 32:
            raise ValidationError("chain transcript cannot be encoded: the election id is 32 bytes")
        if not isinstance(self.blocks, tuple):
            raise ValidationError("chain transcript cannot be encoded: blocks must be a tuple")
        return {
            "blocks": list(self.blocks),
            "election_id": self.election_id.hex(),
            "meta_proof": self.meta_proof,
            "result_proof": self.result_proof,
            "version": CHAIN_TRANSCRIPT_VERSION,
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "ChainTranscript":
        """Strict on the outer shape; raises :class:`ValidationError`.  Verifies nothing."""
        if not isinstance(obj, dict) or "version" not in obj:
            raise ValidationError("malformed chain transcript")
        version = obj["version"]
        if version == 1 and not isinstance(version, bool):
            raise ValidationError(
                "this is a version 1 transcript: it holds no blocks and cannot be checked "
                "against a chain; export the election again with 'medivote audit export'"
            )
        if isinstance(version, bool) or version != CHAIN_TRANSCRIPT_VERSION:
            raise ValidationError("unsupported chain transcript version")
        if set(obj) != _TRANSCRIPT_KEYS:
            raise ValidationError("malformed chain transcript")
        election_id = _unhex(obj["election_id"], 32)
        if election_id is None:
            raise ValidationError("chain transcript: election_id must be 64 lower-case hex digits")
        blocks = obj["blocks"]
        if not isinstance(blocks, list) or len(blocks) > MAX_TRANSCRIPT_BLOCKS:
            raise ValidationError("chain transcript: blocks must be a list")
        for position, record in enumerate(blocks):
            if not isinstance(record, dict) or set(record) != {"block", "commit"}:
                raise ValidationError(f"chain transcript: blocks[{position}] is not a block record")
            block = record["block"]
            if not isinstance(block, dict) or set(block) != {"header", "last_commit", "txs"}:
                raise ValidationError(f"chain transcript: blocks[{position}] is not a block record")
        for name in ("meta_proof", "result_proof"):
            proof = obj[name]
            if proof is not None and (not isinstance(proof, dict) or set(proof) != _PROOF_KEYS):
                raise ValidationError(f"chain transcript: {name} must be null or a state proof")
        return cls(
            election_id=election_id,
            blocks=tuple(blocks),
            meta_proof=obj["meta_proof"],
            result_proof=obj["result_proof"],
        )

    def encode(self) -> bytes:
        """Canonical JSON of :meth:`to_obj`: the bytes to write to a file."""
        try:
            return canonical_bytes(self.to_obj())
        except ValidationError:
            raise
        except MediVoteError as exc:
            raise ValidationError(f"chain transcript cannot be encoded: {exc}") from exc

    @classmethod
    def decode(
        cls, data: bytes, max_bytes: int = DEFAULT_MAX_CHAIN_TRANSCRIPT_BYTES
    ) -> "ChainTranscript":
        """Read back :meth:`encode`.  Raises :class:`ValidationError` for anything else."""
        try:
            obj = canonical_loads(data, max_bytes)
        except MediVoteError as exc:
            raise ValidationError(f"chain transcript is not canonical JSON: {exc}") from exc
        return cls.from_obj(obj)


# -- the report ------------------------------------------------------------------------


@dataclass(frozen=True)
class ChainAuditReport:
    """The outcome of :func:`audit_chain`.

    * ``checks`` - every check in the order it was made (:class:`AuditCheck`);
    * ``verdict`` - ``"verified"`` when every check passed, ``"failed"`` when
      one failed on its own evidence, ``"incomplete"`` when nothing failed
      but something could not be checked (the election is not finished, a
      proof is missing);
    * ``outcome`` - how the audit says the election ended: ``"tallied"``,
      ``"failed"``, ``"setup"`` or ``"closed"`` (not finished), or ``None``
      when the blocks do not hold the election; ``failure_reason`` - for a
      failed election, why;
    * ``height`` - the last block of the transcript; ``finished_height`` -
      the block that finished the election, if any;
    * ``recomputed`` - the result the audit computed (the published layout),
      ``published`` - the result the chain's state holds, as proven;
    * ``genesis_hash`` - the hash of the genesis document everything was
      checked against (``None`` if the document was unusable).  A verdict
      means "under this genesis document": whoever relies on it must know
      from elsewhere that this is the hash of the chain they mean;
    * ``scope`` - for an election that failed, one sentence that says what
      the verdict covers and what it does not; ``None`` otherwise.
    """

    checks: tuple[AuditCheck, ...]
    verdict: str
    election_id: bytes | None = None
    outcome: str | None = None
    failure_reason: str | None = None
    height: int = 0
    finished_height: int | None = None
    recomputed: dict[str, Any] | None = None
    published: dict[str, Any] | None = None
    genesis_hash: bytes | None = None
    scope: str | None = None

    @property
    def ok(self) -> bool:
        return self.verdict == VERDICT_VERIFIED

    def failures(self) -> tuple[AuditCheck, ...]:
        return tuple(check for check in self.checks if not check.passed and not check.skipped)

    def failed_names(self) -> tuple[str, ...]:
        return tuple(check.name for check in self.failures())

    def failed_areas(self) -> tuple[str, ...]:
        """The areas (the part of a check's name before the dot) with a failed check, in order."""
        areas: list[str] = []
        for name in self.failed_names():
            area = name.split(".", 1)[0]
            if area not in areas:
                areas.append(area)
        return tuple(areas)

    def check(self, name: str) -> AuditCheck | None:
        for item in self.checks:
            if item.name == name:
                return item
        return None

    def to_obj(self) -> dict[str, Any]:
        return {
            "checks": [
                {
                    "detail": check.detail,
                    "name": check.name,
                    "passed": check.passed,
                    "skipped": check.skipped,
                }
                for check in self.checks
            ],
            "election_id": None if self.election_id is None else self.election_id.hex(),
            "failure_reason": self.failure_reason,
            "finished_height": self.finished_height,
            "genesis_hash": None if self.genesis_hash is None else self.genesis_hash.hex(),
            "height": self.height,
            "outcome": self.outcome,
            "published": self.published,
            "recomputed": self.recomputed,
            "scope": self.scope,
            "verdict": self.verdict,
        }

    def summary(self) -> str:
        """The report as text: one line per check, pass or fail with its reason."""
        lines = [f"verdict: {self.verdict}"]
        if self.genesis_hash is not None:
            lines.append(f"genesis: {self.genesis_hash.hex()}")
        if self.outcome is not None:
            ending = self.outcome + (f" ({self.failure_reason})" if self.failure_reason else "")
            lines.append(f"election: {ending}, chain height {self.height}")
        if self.scope is not None:
            lines.append(f"scope: {self.scope}")
        for check in self.checks:
            mark = "pass" if check.passed else ("skip" if check.skipped else "FAIL")
            lines.append(f"{mark} {check.name}: {check.detail}")
        return "\n".join(lines)


# -- the genesis document --------------------------------------------------------------


@dataclass
class _Genesis:
    chain_id: str
    time_ms: int
    validators: dict[bytes, int]
    total_power: int
    admins: frozenset[bytes]
    hash: bytes
    validators_hash: bytes


def _read_genesis(obj: object) -> _Genesis | str:
    """The parts of a genesis document the audit needs, or what is wrong with it."""
    if isinstance(obj, (bytes, bytearray)):
        try:
            obj = canonical_loads(bytes(obj))
        except MediVoteError as exc:
            return f"the genesis document is not canonical JSON: {exc}"
    if not isinstance(obj, dict):
        return "the genesis document is not an object"
    for name in ("admins", "chain_id", "genesis_time_ms", "validators"):
        if name not in obj:
            return f"the genesis document has no {name}"
    chain_id, time_ms = obj["chain_id"], obj["genesis_time_ms"]
    if not isinstance(chain_id, str) or not chain_id or not _is_int(time_ms):
        return "the genesis document has no usable chain id and time"
    raw = obj["validators"]
    if not isinstance(raw, list) or not raw:
        return "the genesis document has no validators"
    validators: dict[bytes, int] = {}
    for item in raw:
        if not isinstance(item, dict):
            return "a genesis validator is malformed"
        key = _unhex(item.get("public_key"), 32)
        power = item.get("power")
        if key is None or not _is_int(power, 1, 1_000_000) or key in validators:
            return "a genesis validator is malformed or listed twice"
        if sigs.is_weak_public_key(key):
            return "a genesis validator key is of small order: anyone could sign for it"
        assert isinstance(power, int)
        validators[key] = power
    admins_raw = obj["admins"]
    if not isinstance(admins_raw, list):
        return "the genesis document has no administrators"
    admins: set[bytes] = set()
    for item in admins_raw:
        key = _unhex(item, 32)
        if key is None:
            return "a genesis administrator key is malformed"
        admins.add(key)
    try:
        return _Genesis(
            chain_id=chain_id,
            time_ms=time_ms,
            validators=validators,
            total_power=sum(validators.values()),
            admins=frozenset(admins),
            hash=genesis_hash(obj),
            validators_hash=validators_hash(raw),
        )
    except MediVoteError as exc:
        return f"the genesis document cannot be hashed: {exc}"


# -- the chain -------------------------------------------------------------------------


@dataclass
class _Block:
    height: int
    time_ms: int
    hash: bytes
    state_root: bytes
    txs: list[dict[str, Any]]


def _header_fields(header: object) -> tuple[int, int, bytes, bytes, bytes, bytes, bytes] | None:
    """``(height, time, prev_hash, tx_root, state_root, validators_hash, last_commit_hash)``."""
    if not isinstance(header, dict) or set(header) != _HEADER_KEYS:
        return None
    if not isinstance(header["chain_id"], str) or not _is_int(header["height"], 1):
        return None
    if not _is_int(header["time_ms"]) or _unhex(header["proposer"], 32) is None:
        return None
    fields = [
        _unhex(header[name], 32)
        for name in ("prev_hash", "tx_root", "state_root", "validators_hash", "last_commit_hash")
    ]
    if any(item is None for item in fields):
        return None
    prev, root, state, vals, last = (item for item in fields if item is not None)
    return header["height"], header["time_ms"], prev, root, state, vals, last


def commit_finalises(
    commit: object, chain_id: str, validators: dict[bytes, int], total_power: int,
    height: int, block_hash: bytes,
) -> bool:
    """True iff ``commit`` is signed for exactly this block by more than 2/3 of the power.

    Every signature must be from a distinct validator of the set and must
    verify; signatures are in strictly increasing key order.  Never raises.
    """
    if not isinstance(commit, dict) or set(commit) != {"block_hash", "height", "round", "signatures"}:
        return False
    if commit["height"] != height or not _is_int(commit["height"]):
        return False
    round_ = commit["round"]
    if not _is_int(round_, 0, 2**31 - 1) or commit["block_hash"] != to_hex(block_hash):
        return False
    signatures = commit["signatures"]
    if not isinstance(signatures, list) or not 0 < len(signatures) <= len(validators):
        return False
    try:
        message = vote_sign_bytes(chain_id, height, round_, block_hash)
    except MediVoteError:
        return False
    previous: bytes | None = None
    power = 0
    for entry in signatures:
        if not isinstance(entry, dict) or set(entry) != {"signature", "validator"}:
            return False
        validator = _unhex(entry["validator"], 32)
        signature = _unhex(entry["signature"], 64)
        if validator is None or signature is None:
            return False
        if previous is not None and validator <= previous:
            return False  # unsorted, or the same validator twice
        previous = validator
        if validator not in validators:
            return False
        if not sigs.verify(validator, SIG_TAG_VOTE, message, signature):
            return False
        power += validators[validator]
    return has_quorum(power, total_power)


def _tx_shape_ok(tx: object) -> bool:
    if not isinstance(tx, dict) or set(tx) != _TX_KEYS:
        return False
    if not isinstance(tx["chain_id"], str) or not isinstance(tx["type"], str):
        return False
    if not isinstance(tx["payload"], dict):
        return False
    signer, signature = tx["signer"], tx["signature"]
    if signer is None and signature is None:
        return True
    return _unhex(signer, 32) is not None and _unhex(signature, 64) is not None


def tx_signature_valid(tx: dict[str, Any]) -> bool:
    """True iff a signed transaction's signature verifies (``False`` for an unsigned one).

    ``False``, never an exception, for anything that is not a transaction object.
    """
    if not isinstance(tx, dict) or set(tx) != _TX_KEYS:
        return False
    signer, signature = _unhex(tx["signer"], 32), _unhex(tx["signature"], 64)
    if signer is None or signature is None or sigs.is_weak_public_key(signer):
        return False
    try:
        return sigs.verify(signer, SIG_TAG_TX, tx_sign_bytes(tx), signature)
    except (MediVoteError, RecursionError):
        return False


def _check_chain(transcript: ChainTranscript, genesis: _Genesis, st: _ea._State) -> list[_Block] | None:
    """The blocks, if every chain check passes; ``None`` (reported) otherwise."""
    records = transcript.blocks
    if not isinstance(records, (tuple, list)) or not records:
        st.fail("chain.links", "the transcript holds no blocks")
        return None
    links, roots, commits, signatures = (_ea._Problems() for _ in range(4))
    blocks: list[_Block] = []
    prev_hash, prev_time = genesis.hash, genesis.time_ms
    for position, record in enumerate(records):
        height = position + 1
        try:
            block, commit = record["block"], record["commit"]
            header, txs, last_commit = block["header"], block["txs"], block["last_commit"]
            fields = _header_fields(header)
            if fields is None or not isinstance(txs, list) or not all(_tx_shape_ok(tx) for tx in txs):
                links.append(f"block {height} is malformed")
                break
            h, time_ms, prev, root, state_root, vals, last_hash = fields
            block_hash = header_hash(header)
            if header["chain_id"] != genesis.chain_id:
                links.append(f"block {height} is for another chain")
            if h != height:
                links.append(f"the block at position {height} says it has height {h}")
            if prev != prev_hash:
                links.append(
                    f"block {height} does not extend "
                    + ("the genesis document" if height == 1 else f"block {height - 1}")
                    + " (prev_hash mismatch)"
                )
            if vals != genesis.validators_hash:
                links.append(f"block {height} names another validator set than the genesis")
            if _unhex(header["proposer"], 32) not in genesis.validators:
                links.append(f"block {height} was proposed by a key that is not a genesis validator")
            if time_ms <= prev_time:
                links.append(f"the time of block {height} is not after the block before it")
            if root != tx_root(txs):
                roots.append(f"the transactions of block {height} do not hash to its tx_root")
            if last_hash != commit_hash(last_commit):
                commits.append(f"block {height}: last_commit_hash does not match its last commit")
            if height == 1:
                if last_commit is not None:
                    commits.append("block 1 carries a last commit")
            elif not commit_finalises(
                last_commit, genesis.chain_id, genesis.validators, genesis.total_power,
                height - 1, prev_hash,
            ):
                commits.append(
                    f"the last commit in block {height} is not a valid commit for block {height - 1}"
                )
            if not commit_finalises(
                commit, genesis.chain_id, genesis.validators, genesis.total_power, height, block_hash
            ):
                commits.append(
                    f"the commit of block {height} does not carry valid signatures of more than "
                    "two thirds of the genesis voting power for this block"
                )
            for number, tx in enumerate(txs):
                if tx["chain_id"] != genesis.chain_id:
                    signatures.append(f"block {height}, transaction {number} is for another chain")
                elif tx["signer"] is not None and not tx_signature_valid(tx):
                    signatures.append(
                        f"block {height}, transaction {number}: the signature is invalid"
                    )
        except (MediVoteError, KeyError, TypeError, ValueError, RecursionError):
            links.append(f"block {height} is malformed")
            break
        blocks.append(_Block(height, time_ms, block_hash, state_root, txs))
        prev_hash, prev_time = block_hash, time_ms
    count = len(records)
    ok = st.settle("chain.links", links, f"{count} blocks, each extending the one before, from the genesis")
    ok &= st.settle("chain.tx_roots", roots, f"the transactions of all {count} blocks hash to their tx_root")
    ok &= st.settle(
        "chain.commits",
        commits,
        f"all {count} blocks are final: each commit is signed for its block by more than two "
        f"thirds of the voting power of the {len(genesis.validators)} genesis validators",
    )
    ok &= st.settle("chain.tx_signatures", signatures, "every signed transaction's signature verifies")
    return blocks if ok and len(blocks) == count else None


# -- the election's transactions ---------------------------------------------------------


@dataclass
class _Record:
    """What the blocks hold about one election, and its timeline."""

    config: ElectionConfig | None = None
    created_height: int | None = None
    created_time_ms: int | None = None
    #: The failure record the chain must hold (``None``: not failed, or failed by a
    #: complaint, whose record needs the complaint judged first).
    failure: dict[str, Any] | None = None
    ready_from: set[int] = field(default_factory=set)
    complaint_after_ready: bool = False
    hashes: list[tuple[int, bytes]] = field(default_factory=list)
    salts: list[tuple[int, bytes]] = field(default_factory=list)
    commitments: list[DkgCommitment] = field(default_factory=list)
    shares: list[DkgShares] = field(default_factory=list)
    complaints: list[DkgComplaint] = field(default_factory=list)
    ready: list[PartialDecryption] = field(default_factory=list)
    roll: list[RollEntry] = field(default_factory=list)
    seal: tuple[bytes, int] | None = None
    seed_shares: list[PartialDecryption] = field(default_factory=list)
    ballots: list[Any] = field(default_factory=list)
    batches: list[DecryptionBatch] = field(default_factory=list)
    # the timeline
    status: str | None = None
    failure_reason: str | None = None
    failure_height: int | None = None
    finished_height: int | None = None
    closed_height: int | None = None
    dkg_complete: bool = False
    seed_start: int | None = None
    seed_made: bool = False
    positions: int = 0
    cover: list[set[int]] = field(default_factory=list)
    combined: int = 0
    deadlines: dict[str, int] = field(default_factory=lambda: dict(DEFAULT_DEADLINES))


def _is_for(tx: dict[str, Any], election_id: bytes) -> bool:
    payload = tx["payload"]
    if tx["type"] == T_CREATE:
        try:
            return ElectionConfig.from_obj(payload.get("config")).election_id == election_id
        except (MediVoteError, TypeError, AttributeError):
            return False
    return tx["type"] in _PAYLOAD_KEYS and payload.get("election_id") == election_id.hex()


def _end_of_block(rec: _Record, height: int, time_ms: int) -> None:
    """The chain's end-of-block rules for one election, in the chain's order."""
    config = rec.config
    if config is None or rec.status not in (STATUS_SETUP, STATUS_CLOSED):
        return

    def fail(reason: str, **details: Any) -> None:
        rec.status, rec.failure_reason = STATUS_FAILED, reason
        rec.failure_height = rec.finished_height = height
        rec.failure = {"reason": reason, **details}

    if rec.status == STATUS_SETUP:
        assert rec.created_height is not None
        if not rec.dkg_complete and height >= rec.created_height + rec.deadlines["ceremony"]:
            return fail(
                "ceremony_deadline",
                deadline_height=rec.created_height + rec.deadlines["ceremony"],
                dkg_commits=len(rec.commitments),
                dkg_hashes=len(rec.hashes),
                dkg_ready=len(rec.ready),
                dkg_shares=len(rec.shares),
            )
        if (
            rec.seed_start is not None
            and not rec.seed_made
            and height >= rec.seed_start + rec.deadlines["ring_seed"]
        ):
            return fail(
                "ring_seed_deadline",
                deadline_height=rec.seed_start + rec.deadlines["ring_seed"],
                ring_seed_shares=len(rec.seed_shares),
            )
        if time_ms < config.opens_at_ms:
            return None
        if not (rec.dkg_complete and rec.seal is not None and rec.seed_made):
            return fail(
                "not_ready",
                dkg_complete=rec.dkg_complete,
                ring_seed=rec.seed_made,
                roll_sealed=rec.seal is not None,
            )
        if time_ms < config.closes_at_ms:
            return None
        rec.closed_height = height
        if not rec.ballots:
            rec.status, rec.finished_height = STATUS_TALLIED, height
            return None
        rec.status = STATUS_CLOSED
        rec.positions = 1 + (
            len(rec.ballots)
            if config.ballot_mode == MODE_ENCRYPTED_RANKING
            else len(pairs(config.n_candidates))
        )
        rec.cover = [set() for _ in range(rec.positions)]
    if rec.status == STATUS_CLOSED:
        assert rec.closed_height is not None
        if rec.combined == rec.positions:
            rec.status, rec.finished_height = STATUS_TALLIED, height
        elif height >= rec.closed_height + rec.deadlines["decryption"]:
            fail(
                "decryption_deadline",
                combined=rec.combined,
                deadline_height=rec.closed_height + rec.deadlines["decryption"],
                positions=rec.positions,
            )
    return None


def _extract(
    blocks: list[_Block], election_id: bytes, genesis: _Genesis, st: _ea._State,
    deadlines: dict[str, int] | None,
) -> _Record:
    """Read the election's transactions out of the blocks, in chain order."""
    rec = _Record()
    if deadlines is not None:
        rec.deadlines = deadlines
    decode, signers, create = _ea._Problems(), _ea._Problems(), _ea._Problems()
    ceremony, roll, ring, window, order = (_ea._Problems() for _ in range(5))
    images_before_seed = 0
    trustee_of: dict[bytes, int] = {}
    n = threshold = 0

    for block in blocks:
        for number, tx in enumerate(block.txs):
            if not _is_for(tx, election_id):
                continue
            where = f"block {block.height}, transaction {number} ({tx['type']})"
            kind, payload = tx["type"], tx["payload"]
            signer = _unhex(tx["signer"], 32)
            if kind == T_CREATE:
                if rec.config is not None:
                    create.append(f"{where}: the election is created a second time")
                    continue
                config = ElectionConfig.from_obj(payload["config"])
                if set(payload) != {"config"}:
                    decode.append(f"{where}: malformed payload")
                if signer is None or signer not in genesis.admins:
                    create.append(f"{where}: not signed by an administrator of the genesis document")
                if config.chain_id != genesis.chain_id:
                    create.append(f"{where}: the election is defined for another chain")
                if config.opens_at_ms <= block.time_ms:
                    create.append(f"{where}: the election opens before the block that creates it")
                rec.config, rec.created_height, rec.status = config, block.height, STATUS_SETUP
                rec.created_time_ms = block.time_ms
                trustee_of = {t.sign_key: i for i, t in enumerate(config.trustees, start=1)}
                n, threshold = len(config.trustees), config.threshold
                continue
            config_now = rec.config
            if config_now is None:
                create.append(f"{where}: before the election was created")
                continue
            if rec.status in (STATUS_TALLIED, STATUS_FAILED):
                order.append(f"{where}: after the election was {rec.status}")
                continue
            if set(payload) != _PAYLOAD_KEYS[kind]:
                decode.append(f"{where}: malformed payload")
                continue
            setup = rec.status == STATUS_SETUP and block.time_ms < config_now.opens_at_ms
            trustee = trustee_of.get(signer) if signer is not None else None
            try:
                if kind in (T_ROLL_ADD, T_ROLL_SEAL):
                    if signer != config_now.registrar:
                        signers.append(f"{where}: not signed by the election's registrar")
                    if not setup or rec.seal is not None:
                        roll.append(f"{where}: after the roll was sealed or the setup phase ended")
                    if kind == T_ROLL_ADD:
                        entries = payload["entries"]
                        if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_ROLL_ADD:
                            raise ValidationError("a roll_add carries between 1 and 200 entries")
                        rec.roll.extend(RollEntry.from_obj(item) for item in entries)
                    else:
                        digest = _unhex(payload["digest"], 32)
                        if digest is None or not _is_int(payload["count"]):
                            raise ValidationError("malformed roll seal")
                        rec.seal = (digest, payload["count"])
                        if rec.dkg_complete:
                            rec.seed_start = block.height
                    continue
                if kind == T_BALLOT:
                    if signer is not None:
                        signers.append(f"{where}: a ballot must not be signed")
                    item = payload["ballot"]
                    ballot: Any = (
                        RankedBallot.from_obj(item, config_now)
                        if config_now.ballot_mode == MODE_ENCRYPTED_RANKING
                        else PairwiseBallot.from_obj(item, config_now)
                    )
                    if not rec.seed_made or rec.status != STATUS_SETUP:
                        images_before_seed += 1
                        window.append(f"{where}: cast before the rings existed or after closing")
                    elif not config_now.opens_at_ms <= block.time_ms < config_now.closes_at_ms:
                        window.append(
                            f"{where}: cast in a block with time {block.time_ms}, outside the "
                            f"voting window {config_now.opens_at_ms}..{config_now.closes_at_ms}"
                        )
                    rec.ballots.append(ballot)
                    continue
                # everything else is a trustee's
                if trustee is None:
                    signers.append(f"{where}: not signed by a trustee of this election")
                    continue
                if kind == T_DECRYPT:
                    batch = DecryptionBatch.from_obj(payload["batch"])
                    if batch.trustee != trustee:
                        signers.append(f"{where}: trustee {trustee} sent the shares of trustee {batch.trustee}")
                    if rec.status != STATUS_CLOSED:
                        order.append(f"{where}: decryption shares before the election was closed")
                    else:
                        first, count = batch.first_position, len(batch.points)
                        for position in range(max(first, 0), min(first + count, rec.positions)):
                            before = len(rec.cover[position])
                            rec.cover[position].add(trustee)
                            if before < threshold <= len(rec.cover[position]):
                                rec.combined += 1
                    rec.batches.append(batch)
                    continue
                if kind == T_SEED:
                    part = partial_from_obj(payload["partial"])
                    if part.index != trustee:
                        signers.append(f"{where}: trustee {trustee} sent the part of trustee {part.index}")
                    if not setup or not rec.dkg_complete or rec.seal is None or rec.seed_made:
                        ring.append(
                            f"{where}: a part of the ring seed before the ceremony was complete "
                            "and the roll sealed, or after the seed was made"
                        )
                    rec.seed_shares.append(part)
                    if len(rec.seed_shares) == threshold:
                        rec.seed_made = True
                    continue
                if not setup or rec.dkg_complete:
                    ceremony.append(f"{where}: after the ceremony was complete or the setup phase ended")
                if kind == T_PRECOMMIT:
                    digest = _unhex(payload["commitment_hash"], 32)
                    if digest is None:
                        raise ValidationError("malformed commitment hash")
                    if rec.commitments:
                        ceremony.append(f"{where}: a commitment hash after a commitment was visible")
                    rec.hashes.append((trustee, digest))
                elif kind == T_COMMIT:
                    salt = _unhex(payload["salt"], 32)
                    commitment = DkgCommitment.from_obj(payload["commitment"])
                    if salt is None:
                        raise ValidationError("malformed commitment salt")
                    if commitment.index != trustee:
                        signers.append(f"{where}: trustee {trustee} sent the commitment of trustee {commitment.index}")
                    if len({index for index, _ in rec.hashes}) < n:
                        ceremony.append(
                            f"{where}: a commitment was published before every trustee's "
                            "commitment hash was on the chain"
                        )
                    rec.commitments.append(commitment)
                    rec.salts.append((commitment.index, salt))
                elif kind == T_SHARES:
                    message = DkgShares.from_obj(payload["shares"])
                    if message.dealer != trustee:
                        signers.append(f"{where}: trustee {trustee} sent the shares of trustee {message.dealer}")
                    if trustee not in {c.index for c in rec.commitments}:
                        ceremony.append(f"{where}: shares before the trustee's own commitment")
                    rec.shares.append(message)
                elif kind == T_READY:
                    proof = partial_from_obj(payload["proof"])
                    if proof.index != trustee:
                        signers.append(f"{where}: trustee {trustee} sent the proof of trustee {proof.index}")
                    if len(rec.commitments) < n or len(rec.shares) < n:
                        ceremony.append(f"{where}: before every commitment and shares message")
                    rec.ready.append(proof)
                    rec.ready_from.add(trustee)
                    if len({p.index for p in rec.ready}) == n and len(rec.ready) == n:
                        rec.dkg_complete = True
                        if rec.seal is not None:
                            rec.seed_start = block.height
                elif kind == T_COMPLAINT:
                    complaint = DkgComplaint.from_obj(payload["complaint"])
                    if complaint.complainer != trustee:
                        signers.append(f"{where}: trustee {trustee} complained in another's name")
                    rec.complaints.append(complaint)
                    rec.complaint_after_ready = trustee in rec.ready_from
                    rec.status, rec.failure_reason = STATUS_FAILED, "dkg_complaint"
                    rec.failure_height = rec.finished_height = block.height
            except (MediVoteError, TypeError, KeyError, AttributeError) as exc:
                decode.append(f"{where}: does not decode ({type(exc).__name__})")
        _end_of_block(rec, block.height, block.time_ms)

    if rec.config is None:
        create.append("the blocks hold no election_create for this election")
    st.settle("record.create", create, "created once, by an administrator of the genesis document")
    st.settle("record.decode", decode, "every transaction of the election decodes strictly")
    st.settle("record.signers", signers, "every message was signed by the role it belongs to")
    st.settle("record.order", order, "nothing was accepted after the election finished, no share before it closed")
    st.settle(
        "ceremony.order",
        ceremony,
        "every commitment hash was on the chain before the first commitment; shares and "
        "proofs followed in order",
    )
    st.settle("roll.order", roll, "the roll was filled and sealed once, before the opening time")
    st.settle("ring.order", ring, "the parts of the ring seed came after the ceremony and the seal")
    st.settle(
        "ballots.window",
        window,
        f"all {len(rec.ballots)} ballots on the chain were cast inside the voting window, "
        "after the rings existed",
    )
    return rec


# -- the published record ----------------------------------------------------------------


def _expected_result(config: ElectionConfig, st: _ea._State) -> dict[str, Any] | None:
    """The result object a chain publishes, from the audit's own recount."""
    recomputed = st.recomputed
    if recomputed is None:
        return None
    n = config.n_candidates
    if recomputed.ballots == 0:
        return {
            "ballots": 0,
            "condorcet_winner": None,
            "counted": 0,
            "irv_winner": None,
            "mode": config.ballot_mode,
            "note": "no ballots were cast",
            "pairwise": [[0] * n for _ in range(n)],
            "rule": config.tally_rule,
            "spoiled": 0,
            "tally": None,
            "tie_seed": None,
            "winner": None,
            "winners_differ": False,
        }
    outcome = st.outcome
    if outcome is None or recomputed.tie_seed is None:
        return None
    differ = (
        outcome.condorcet_winner is not None
        and outcome.irv_winner is not None
        and outcome.condorcet_winner != outcome.irv_winner
    )
    return {
        "ballots": recomputed.ballots,
        "condorcet_winner": outcome.condorcet_winner,
        "counted": recomputed.ballots - recomputed.spoiled,
        "irv_winner": outcome.irv_winner,
        "mode": config.ballot_mode,
        "note": None,
        "pairwise": [list(row) for row in outcome.pairwise],
        "rule": config.tally_rule,
        "spoiled": recomputed.spoiled,
        "tally": outcome.to_obj(),
        "tie_seed": recomputed.tie_seed.hex(),
        "winner": outcome.winner,
        "winners_differ": differ,
    }


def _expected_deadlines(deadlines: object) -> dict[str, int] | None:
    """The deadlines the caller expects, if they are three positive block counts."""
    if deadlines is None:
        return dict(DEFAULT_DEADLINES)
    if not isinstance(deadlines, dict) or set(deadlines) != set(DEFAULT_DEADLINES):
        return None
    if not all(_is_int(value, 1) for value in deadlines.values()):
        return None
    return {key: int(value) for key, value in deadlines.items()}


#: Every field of the chain's record of an election (``election/<id>/meta``).
_META_KEYS = frozenset(
    {
        "ballot_digest", "ballots", "batches", "closed_height", "combined", "created_height",
        "created_time_ms", "deadlines", "dkg_commits", "dkg_complete", "dkg_hashes", "dkg_ready",
        "dkg_shares", "failure", "finished_height", "positions", "ring_count", "ring_seed",
        "ring_seed_shares", "roll_count", "roll_digest", "roll_sealed", "seed_start_height", "status",
    }
)  # fmt: skip


def _same_json(left: object, right: object) -> bool:
    """Equal as JSON values (``true`` is not ``1``); ``False`` for what has no encoding."""
    try:
        return canonical_bytes(left) == canonical_bytes(right)
    except (MediVoteError, TypeError, ValueError, RecursionError):
        return False


def _check_complaint(rec: _Record, election_id: bytes, st: _ea._State) -> None:
    """An election ended by a complaint: judge the complaint again, as a chain does before accepting it."""
    config = rec.config
    assert config is not None
    problems = _ea._Problems()
    verdict: str | None = None
    complaint = rec.complaints[0] if rec.complaints else None
    if complaint is None:
        problems.append("the blocks hold no complaint")
    else:
        commitment = next((c for c in rec.commitments if c.index == complaint.dealer), None)
        shares = next((m for m in rec.shares if m.dealer == complaint.dealer), None)
        if rec.complaint_after_ready:
            problems.append(
                "the complaining trustee had already declared its shares good: no chain accepts "
                "the complaint"
            )
        if commitment is None or shares is None:
            problems.append(
                "the trustee complained about had not published a commitment and shares: no "
                "chain accepts the complaint"
            )
        else:
            verdict = judge_complaint(
                election_id,
                config.threshold,
                [trustee.transport_key for trustee in config.trustees],
                commitment,
                shares,
                complaint,
            )
            if verdict is None:
                problems.append(
                    "the complaint cannot be judged (its proof fails, or the messages it is "
                    "about do not verify): no chain accepts it, so the election did not fail by it"
                )
    if complaint is not None and verdict is not None and not problems.count:
        rec.failure = {
            "complainer": complaint.complainer,
            "dealer": complaint.dealer,
            "reason": "dkg_complaint",
            "verdict": verdict,
        }
    st.settle(
        "outcome.complaint",
        problems,
        "the complaint that ended the ceremony was judged again from the dealer's commitment "
        f"and shares: decided against the {verdict} (either verdict ends the ceremony)",
    )


def _check_outcome(rec: _Record, meta: object, st: _ea._State, election_id: bytes) -> None:
    """How the election ended, by the audit's replay, against the chain's record.

    Every field of the record is worked out again from the blocks and
    compared; a field the audit does not know fails the check.
    """
    ending = {
        STATUS_TALLIED: f"the election was tallied at height {rec.finished_height}",
        STATUS_FAILED: (
            f"the election failed for reason {rec.failure_reason} at height {rec.failure_height}, "
            "correctly: that is what the blocks say happened"
        ),
        STATUS_CLOSED: "voting is closed and the decryption is not finished",
        STATUS_SETUP: "the election is not finished",
    }.get(rec.status or "", "the election does not exist")
    if not isinstance(meta, dict):
        st.skip("outcome.status", f"{ending}; the transcript carries no proof of the chain's record of it")
        return
    failure = meta.get("failure")
    recorded_reason = failure.get("reason") if isinstance(failure, dict) else None
    problems = _ea._Problems()
    if meta.get("status") != rec.status:
        problems.append(
            f"the chain's record says {meta.get('status')!r:.40}, the blocks say {rec.status!r}"
        )
    if recorded_reason != rec.failure_reason:
        problems.append(
            f"the chain's record gives the reason {recorded_reason!r:.60}, the blocks give "
            f"{rec.failure_reason!r}"
        )
    if meta.get("finished_height") != rec.finished_height:
        problems.append(
            f"the chain's record says it finished at height {meta.get('finished_height')!r:.40}, "
            f"the blocks say {rec.finished_height!r}"
        )
    if not _same_json(meta.get("deadlines"), rec.deadlines):
        problems.append(
            f"deadlines: the chain's record says {meta.get('deadlines')!r:.120}, the audit ran "
            f"the timeline under {rec.deadlines!r}"
        )
    expected: dict[str, Any] = {
        "ballots": len(rec.ballots),
        "batches": len(rec.batches),
        "closed_height": rec.closed_height,
        "combined": rec.combined,
        "created_height": rec.created_height,
        "created_time_ms": rec.created_time_ms,
        "dkg_commits": len(rec.commitments),
        "dkg_complete": rec.dkg_complete,
        "dkg_hashes": len(rec.hashes),
        "dkg_ready": len(rec.ready),
        "dkg_shares": len(rec.shares),
        "finished_height": rec.finished_height,
        "positions": rec.positions,
        "ring_seed_shares": len(rec.seed_shares),
        "roll_count": len(rec.roll),
        "roll_digest": None if rec.seal is None else rec.seal[0].hex(),
        "roll_sealed": rec.seal is not None,
        "seed_start_height": rec.seed_start,
        "status": rec.status,
    }
    # What cannot always be worked out is compared whenever it can.  When it cannot,
    # another check has failed already (the complaint, the ring seed, a ballot).
    if rec.status != STATUS_FAILED:
        expected["failure"] = None
    elif rec.failure is not None:
        expected["failure"] = rec.failure
    if not rec.seed_made:
        expected["ring_seed"], expected["ring_count"] = None, 0
    elif st.ring_seed is not None and st.rings is not None:
        expected["ring_seed"], expected["ring_count"] = st.ring_seed.hex(), len(st.rings)
    try:
        expected["ballot_digest"] = _ea.ballots_digest(election_id, rec.ballots).hex()
    except (MediVoteError, TypeError, ValueError, AttributeError):
        pass
    for name in sorted(expected):
        if name not in meta or not _same_json(meta[name], expected[name]):
            problems.append(
                f"{name}: the chain's record says {meta.get(name, 'nothing')!r:.60}, the blocks "
                f"give {expected[name]!r:.60}"
            )
    unknown = sorted(str(name) for name in set(meta) - _META_KEYS)
    if unknown:
        problems.append(
            f"the chain's record has {len(unknown)} fields the audit does not know "
            f"(first: {unknown[0]!r:.40})"
        )
    if rec.status == STATUS_SETUP or rec.status == STATUS_CLOSED:
        if problems.count:
            st.settle("outcome.status", problems, "")
        else:
            st.skip("outcome.status", f"{ending} at the last block of the transcript")
        return
    st.settle(
        "outcome.status",
        problems,
        f"{ending}, and all {len(_META_KEYS)} fields of the chain's record of it are the ones "
        "worked out from the blocks",
    )


def _compare_published(config: ElectionConfig, published: object, st: _ea._State) -> dict[str, Any] | None:
    expected = _expected_result(config, st)
    if expected is None:
        st.skip("result.published", "the result could not be recomputed")
        return None
    if not isinstance(published, dict):
        st.skip("result.published", "the transcript carries no proof of the published result")
        return expected
    # As JSON values at every depth: a matrix of true and false is not one of 1 and 0.
    different = sorted(
        str(key)
        for key in set(expected) | set(published)
        if key not in expected or key not in published or not _same_json(expected[key], published[key])
    )
    if different:
        st.fail(
            "result.published",
            "the published result differs from the recount in: "
            + ", ".join(f"{name!r:.40}" for name in different[:12]),
        )
    else:
        st.ok(
            "result.published",
            f"all {len(expected)} published fields (winner, counts, matrix, seed and the full "
            "tally) are the ones recomputed",
        )
    return expected


# -- the entry point ---------------------------------------------------------------------


def _guard(st: _ea._State, phase: str, step: Callable[[], Any]) -> Any:
    try:
        return step()
    except Exception as exc:  # the audit must not raise on any transcript
        st.fail(
            f"{phase}.error",
            f"the {phase} checks stopped on an unexpected {type(exc).__name__}: not verified",
        )
        return None


def audit_chain(
    transcript: ChainTranscript,
    genesis: object,
    params: AuditParams | None = None,
    *,
    deadlines: dict[str, int] | None = None,
    expected_genesis_hash: bytes | None = None,
) -> ChainAuditReport:
    """Re-check one election from the chain's blocks.  Never raises.

    ``genesis`` is the genesis document: the decoded JSON object, or its
    canonical bytes.  The caller must have it from somewhere they trust; it
    is the only thing the audit takes on trust.  The report names it by its
    hash (``genesis_hash``): "verified" means verified under that document,
    and a chain made up together with its own genesis document verifies
    under it like any other.  ``expected_genesis_hash`` (32 bytes), if given,
    is the hash the caller knows the chain by: any other document fails
    ``chain.genesis`` and nothing else is looked at.

    ``deadlines`` is for a chain that runs under other deadlines than
    :data:`DEFAULT_DEADLINES` (``{"ceremony", "decryption", "ring_seed"}``
    in blocks).  The timeline is replayed under these; what the chain's
    record says the deadlines were is compared with them, not believed.
    """
    st = _ea._State()
    limits = _expected_deadlines(deadlines)
    if limits is None:
        st.fail("outcome.deadlines", "the deadlines given to the audit are not three positive block counts")
        limits = dict(DEFAULT_DEADLINES)
    if not isinstance(params, AuditParams):
        params = AuditParams()
    if not isinstance(transcript, ChainTranscript) or not isinstance(transcript.election_id, bytes):
        st.fail("chain.links", "not a chain transcript")
        return _finish(st, None, None, 0, None, None)
    election_id = transcript.election_id
    parsed = _guard(st, "chain", lambda: _read_genesis(genesis))
    if not isinstance(parsed, _Genesis):
        st.fail("chain.genesis", str(parsed) if parsed else "the genesis document is unusable")
        return _finish(st, election_id, None, 0, None, None)
    pinned = expected_genesis_hash is not None
    if pinned and not (
        isinstance(expected_genesis_hash, (bytes, bytearray))
        and bytes(expected_genesis_hash) == parsed.hash
    ):
        wanted = (
            bytes(expected_genesis_hash).hex()
            if isinstance(expected_genesis_hash, (bytes, bytearray))
            else "something that is not a hash"
        )
        st.fail(
            "chain.genesis",
            f"the genesis document given has the hash {parsed.hash.hex()}, not the expected "
            f"{wanted:.128}: it is not the genesis document of the chain you mean",
        )
        return _finish(st, election_id, None, 0, None, None, genesis_hash=parsed.hash)
    st.ok(
        "chain.genesis",
        f"genesis document {parsed.hash.hex()}"
        + (" (the hash expected)" if pinned else " (compare this hash with the published one)")
        + f", chain {parsed.chain_id!r:.60}: {len(parsed.validators)} validators with a total "
        f"voting power of {parsed.total_power}",
    )
    blocks = _guard(st, "chain", lambda: _check_chain(transcript, parsed, st))
    if not blocks:
        for name in ("chain.state", "record.create", "outcome.status"):
            st.skip(name, "needs a chain that verifies")
        count = len(transcript.blocks) if isinstance(transcript.blocks, (tuple, list)) else 0
        return _finish(st, election_id, None, count, None, None, genesis_hash=parsed.hash)
    last = blocks[-1]

    # What the chain's state says, proven under the last block's state root.
    meta: Any = None
    published: Any = None
    problems = _ea._Problems()
    for name, proof in (("meta", transcript.meta_proof), ("result", transcript.result_proof)):
        if proof is None:
            continue
        proven = verify_state_proof(proof, last.state_root, state_key(election_id, name))
        if proven is None:
            problems.append(
                f"the proof of the election's {name} does not verify under the state root of "
                f"block {last.height}, the last block of the transcript"
            )
        elif name == "meta":
            meta = proven[0]
        else:
            published = proven[0]
    if transcript.meta_proof is None and not problems.count:
        st.skip("chain.state", "the transcript carries no proof of the chain's record of the election")
    else:
        st.settle(
            "chain.state",
            problems,
            f"the chain's record of the election is proven under the state root of block {last.height}",
        )

    rec = _guard(st, "record", lambda: _extract(blocks, election_id, parsed, st, limits))
    if not isinstance(rec, _Record) or rec.config is None:
        st.skip("outcome.status", "needs the election's transactions")
        return _finish(st, election_id, None, last.height, None, published, genesis_hash=parsed.hash)
    config = rec.config

    announced: AnnouncedResult | None = None
    if isinstance(published, dict) and rec.status != STATUS_FAILED:
        try:
            announced = AnnouncedResult.from_chain_result(published)
        except MediVoteError:
            st.fail("result.announced", "the published result is not a result object")
    digest = _unhex(meta.get("ballot_digest"), 32) if isinstance(meta, dict) else None
    record = ElectionTranscript(
        election=config,
        dkg_commitments=tuple(rec.commitments),
        dkg_shares=tuple(rec.shares),
        dkg_complaints=tuple(rec.complaints),
        roll=tuple(rec.roll),
        ballots=tuple(rec.ballots),
        decryption_batches=tuple(rec.batches),
        result=announced,
        roll_digest=None if rec.seal is None else rec.seal[0],
        ballot_digest=digest,
        dkg_hashes=tuple(rec.hashes),
        dkg_salts=tuple(rec.salts),
        ready_proofs=tuple(rec.ready),
        ring_seed_shares=tuple(rec.seed_shares),
    )

    def roll_count() -> None:
        if rec.seal is None:
            return
        if rec.seal[1] == len(rec.roll):
            st.ok("roll.count", f"the roll was sealed with the count of its keys, {len(rec.roll)}")
        else:
            st.fail(
                "roll.count",
                f"the roll was sealed with a count of {rec.seal[1]}, the chain holds {len(rec.roll)} keys",
            )

    recomputed: dict[str, Any] | None = None
    scope: str | None = None
    _ea._guarded(st, "definition", lambda: _ea._check_definition(record, st))
    if st.election_id != election_id:
        st.fail("definition.id", "the definition on the chain does not hash to the election id")
    elif rec.status == STATUS_FAILED:
        # No result exists.  Every step the election completed before it failed is
        # verified in full, exactly as for an election that was counted; the step it
        # failed in is incomplete by definition and its messages are only checked for
        # who sent them, their order and their form (record.*, *.order above).
        verified: list[str] = []
        unverified: list[str] = []
        if rec.failure_reason == "dkg_complaint":
            _guard(st, "outcome", lambda: _check_complaint(rec, election_id, st))
            verified.append("the complaint that ended the key ceremony")
        if rec.dkg_complete:
            _ea._guarded(st, "ceremony", lambda: _ea._check_ceremony(record, st))
            verified.append("the key ceremony")
        elif rec.hashes or rec.commitments or rec.shares or rec.ready:
            unverified.append("the proofs in the messages of the key ceremony, which was not completed")
        if rec.dkg_complete and rec.seal is not None and rec.seed_made:
            _ea._guarded(st, "roll", lambda: _ea._check_roll(record, st))
            _guard(st, "roll", roll_count)
            verified.append("the roll, the ring seed and the rings")
        elif rec.roll or rec.seed_shares:
            unverified.append(
                "the proofs of possession of the keys on the roll and the parts of the ring "
                "seed, which was never made"
            )
        if st.rings is not None and rec.closed_height is not None:
            _ea._guarded(st, "ballots", lambda: _ea._check_ballots(record, st, params))
            verified.append(f"all {len(rec.ballots)} ballots")
        elif rec.ballots:
            unverified.append("the ballots")
        if rec.batches:
            unverified.append(
                f"the {len(rec.batches)} decryption shares that were published (too few to "
                "decrypt anything)"
            )
        scope = (
            "this election FAILED and has no result: nothing was counted.  Verified: that the "
            "blocks are the validators' chain, that the election failed for this reason at this "
            "block, that the chain's record says the same, and in full "
            + ("; ".join(verified) if verified else "no step, because none was completed")
            + ".  NOT verified"
            + (": " + "; ".join(unverified) if unverified else ": nothing that is on the chain")
            + "."
        )
        st.ok("outcome.scope", scope)
    else:
        _ea._guarded(st, "ceremony", lambda: _ea._check_ceremony(record, st))
        _ea._guarded(st, "roll", lambda: _ea._check_roll(record, st))
        _guard(st, "roll", roll_count)
        _ea._guarded(st, "ballots", lambda: _ea._check_ballots(record, st, params))
        _ea._guarded(st, "decryption", lambda: _ea._check_decryption(record, st, params))
        _ea._guarded(st, "result", lambda: _ea._check_result(record, st, params))
        recomputed = _guard(st, "result", lambda: _compare_published(config, published, st))
    _guard(st, "outcome", lambda: _check_outcome(rec, meta, st, election_id))
    if rec.status == STATUS_FAILED and published is not None:
        st.fail("outcome.result", "the chain's state holds a result for an election that failed")
    return _finish(
        st, election_id, rec, last.height, recomputed, published, genesis_hash=parsed.hash, scope=scope
    )


def _finish(
    st: _ea._State,
    election_id: bytes | None,
    rec: _Record | None,
    height: int,
    recomputed: dict[str, Any] | None,
    published: object,
    *,
    genesis_hash: bytes | None = None,
    scope: str | None = None,
) -> ChainAuditReport:
    checks = tuple(st.checks)
    if any(not check.passed and not check.skipped for check in checks):
        verdict = VERDICT_FAILED
    elif any(check.skipped for check in checks) or rec is None:
        verdict = VERDICT_INCOMPLETE
    else:
        verdict = VERDICT_VERIFIED
    return ChainAuditReport(
        checks=checks,
        verdict=verdict,
        election_id=election_id,
        outcome=None if rec is None else rec.status,
        failure_reason=None if rec is None else rec.failure_reason,
        height=height,
        finished_height=None if rec is None else rec.finished_height,
        recomputed=recomputed,
        published=published if isinstance(published, dict) else None,
        genesis_hash=genesis_hash,
        scope=scope,
    )
