"""The transaction envelope.

A transaction is ``(chain_id, type, payload)`` plus, for everything except
anonymous ballots, the Ed25519 key that sent it and its signature.  This layer
gives a transaction its bytes, its identity and its authenticity.  What a
payload *means* is decided by the state machine; here it is an opaque
canonical JSON object.

Design points:

* **One encoding.**  ``encode()`` is the canonical JSON of ``to_obj()`` and
  ``decode()`` accepts nothing else, so a transaction has exactly one byte
  string and ``tx_id`` (a tagged hash of it) identifies it.
* **Two identifiers, on purpose.**  ``tx_id`` covers the signature: it names
  exactly the bytes that are in a block and under ``tx_root``, and a copy of
  somebody's transaction with a broken signature has a different id, so it
  cannot take the real one's place in anything keyed by id.  The price is
  that the id is not unique per *content*.  Nobody else is known to be able
  to turn a valid signature into a second one (the verifier in use refuses
  ``S >= L``, which is tested, and ``R`` and the signer's key both go into
  what is signed), but the signer can: Ed25519 nonces are the signer's choice,
  so the holder of the key can sign the same content again and get a second
  id.
  ``content_id`` therefore hashes everything *except* the signature and is
  the same for every signature of one content.  Use ``tx_id`` to name bytes
  (indexes, inclusion proofs, gossip) and ``content_id`` to recognise "this
  was already said" (replay protection in the state machine and the mempool).
  Stopping replays is still the state machine's job.
* **Bound to the chain.**  ``chain_id`` is inside the signed bytes, so a
  transaction signed for one chain is worthless on another.
* **Immutable.**  The payload is deep-copied into read-only containers when the
  transaction is built.  Neither the caller's original nor ``tx.payload`` can
  be used to change the bytes after the id has been computed.
* **Bounded.**  At most ``MAX_TX_BYTES`` encoded, payload nesting at most
  ``MAX_PAYLOAD_DEPTH``, which leaves room to embed a transaction in a block
  (and the block in a larger message) without reaching the codec's depth limit.

Errors: bytes that are not canonical JSON, or too long, raise
``EncodingError``; a well-formed JSON value that is not a valid transaction
raises ``ValidationError``.  ``signature_valid`` never raises.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, NoReturn, Optional

from ..codec import canonical_bytes, canonical_loads, from_hex, tagged_hash, to_hex
from ..crypto import sigs
from ..crypto.sigs import SigningKey
from ..errors import EncodingError, ValidationError

MAX_TX_BYTES = 262144
MAX_PAYLOAD_DEPTH = 16
SIG_TAG_TX = "chain/tx"

_TAG_TX_ID = "medivote/tx/id"
_TAG_TX_CONTENT = "medivote/tx/content"
_CHAIN_ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
_TX_TYPE_RE = re.compile(r"[a-z][a-z0-9_]{0,31}")
_TX_KEYS = frozenset({"chain_id", "payload", "signature", "signer", "type"})


def is_chain_id(value: object) -> bool:
    """True iff ``value`` is a valid chain id: ``^[a-z0-9][a-z0-9-]{0,31}$``."""
    return isinstance(value, str) and _CHAIN_ID_RE.fullmatch(value) is not None


def is_tx_type(value: object) -> bool:
    """True iff ``value`` is a valid transaction type: ``^[a-z][a-z0-9_]{0,31}$``."""
    return isinstance(value, str) and _TX_TYPE_RE.fullmatch(value) is not None


# -- small-order Ed25519 keys ------------------------------------------------
#
# ``crypto.sigs`` refuses public keys of small order, for which anyone can
# produce a valid signature.  The check is repeated here and in the genesis
# document so that such a key is refused by name, not only at verification.


def is_weak_key(public_key: object) -> bool:
    """True iff ``public_key`` is an Ed25519 key of small order (see ``crypto.sigs``)."""
    return isinstance(public_key, bytes) and sigs.is_weak_public_key(public_key)


# -- read-only payloads ------------------------------------------------------


def _read_only(self: Any, *args: Any, **kwargs: Any) -> NoReturn:
    raise TypeError("a transaction payload is immutable; copy it with to_obj() to change it")


class _FrozenDict(dict[str, Any]):
    """A ``dict`` that cannot be changed through its methods."""

    __slots__ = ()
    __setitem__ = __delitem__ = clear = pop = popitem = _read_only
    setdefault = update = __ior__ = _read_only

    def __reduce__(self) -> tuple[Any, ...]:  # copies and pickles as a plain dict
        return (dict, (dict(self),))


class _FrozenList(list[Any]):
    """A ``list`` that cannot be changed through its methods."""

    __slots__ = ()
    __setitem__ = __delitem__ = append = extend = insert = _read_only
    pop = remove = clear = sort = reverse = _read_only
    __iadd__ = __imul__ = _read_only

    def __reduce__(self) -> tuple[Any, ...]:
        return (list, (list(self),))


def _freeze(value: Any, depth: int) -> Any:
    """Deep copy of a JSON value into read-only containers, bounded in depth."""
    if depth > MAX_PAYLOAD_DEPTH:
        raise ValidationError("transaction payload is nested too deeply")
    if isinstance(value, dict):
        return _FrozenDict((key, _freeze(item, depth + 1)) for key, item in value.items())
    if isinstance(value, (list, tuple)):
        return _FrozenList(_freeze(item, depth + 1) for item in value)
    return value  # scalars are immutable; anything that is not JSON is rejected by the codec


def _thaw(value: Any) -> Any:
    """Plain, mutable deep copy of a frozen JSON value."""
    if isinstance(value, dict):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_thaw(item) for item in value]
    return value


def _optional_hex(value: Any, length: int, what: str) -> Optional[bytes]:
    if value is None:
        return None
    try:
        return from_hex(value, length)
    except EncodingError as exc:
        raise ValidationError(f"malformed transaction {what}") from exc


# -- the envelope ------------------------------------------------------------


@dataclass(frozen=True, eq=False)
class Tx:
    """One transaction.  Equal, and hashed, by its canonical encoding."""

    chain_id: str
    type: str
    payload: dict[str, Any]
    signer: Optional[bytes] = None
    signature: Optional[bytes] = None
    _encoded: bytes = field(init=False, repr=False, default=b"")
    _tx_id: bytes = field(init=False, repr=False, default=b"")
    _signature_ok: Optional[bool] = field(init=False, repr=False, default=None)
    _content_id: Optional[bytes] = field(init=False, repr=False, default=None)

    def __post_init__(self) -> None:
        if not is_chain_id(self.chain_id):
            raise ValidationError("invalid chain id")
        if not is_tx_type(self.type):
            raise ValidationError("invalid transaction type")
        if not isinstance(self.payload, dict):
            raise ValidationError("a transaction payload must be an object")
        if (self.signer is None) != (self.signature is None):
            raise ValidationError("signer and signature must be given together")
        if self.signer is not None and (
            not isinstance(self.signer, bytes) or len(self.signer) != sigs.PUBLIC_KEY_BYTES
        ):
            raise ValidationError("a transaction signer is a 32-byte public key")
        if self.signature is not None and (
            not isinstance(self.signature, bytes) or len(self.signature) != sigs.SIGNATURE_BYTES
        ):
            raise ValidationError("a transaction signature is 64 bytes")
        object.__setattr__(self, "payload", _freeze(self.payload, 0))
        try:
            encoded = canonical_bytes(
                {
                    "chain_id": self.chain_id,
                    "payload": self.payload,
                    "signature": None if self.signature is None else to_hex(self.signature),
                    "signer": None if self.signer is None else to_hex(self.signer),
                    "type": self.type,
                }
            )
        except EncodingError as exc:
            raise ValidationError(f"transaction payload has no canonical encoding: {exc}") from exc
        if len(encoded) > MAX_TX_BYTES:
            raise ValidationError("transaction is larger than MAX_TX_BYTES")
        object.__setattr__(self, "_encoded", encoded)
        object.__setattr__(self, "_tx_id", tagged_hash(_TAG_TX_ID, encoded))

    # -- identity ------------------------------------------------------------

    @property
    def tx_id(self) -> bytes:
        """32-byte identifier: a tagged hash of ``encode()``."""
        return self._tx_id

    @property
    def content_id(self) -> bytes:
        """32-byte identifier of what the transaction says: a tagged hash of ``sign_bytes()``.

        Unlike ``tx_id`` it does not cover the signature, so it is the same for
        every signature the signer may produce over the same chain id, type,
        payload and signer.  Two transactions with one ``content_id`` are the
        same statement by the same sender; whether a second one is a replay is
        for the state machine to decide.  A signed and an unsigned transaction
        never share a ``content_id`` (the signer is part of the content).
        """
        if self._content_id is None:
            object.__setattr__(self, "_content_id", tagged_hash(_TAG_TX_CONTENT, self.sign_bytes()))
        assert self._content_id is not None
        return self._content_id

    @property
    def is_signed(self) -> bool:
        return self.signer is not None

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Tx) and self._encoded == other._encoded

    def __hash__(self) -> int:
        return hash(self._tx_id)

    def __copy__(self) -> "Tx":
        return self

    def __deepcopy__(self, memo: dict[int, Any]) -> "Tx":
        return self

    # -- signatures ----------------------------------------------------------

    def sign_bytes(self) -> bytes:
        """The bytes the signer signs: everything except the signature itself."""
        return canonical_bytes(
            {
                "chain_id": self.chain_id,
                "payload": self.payload,
                "signer": None if self.signer is None else to_hex(self.signer),
                "type": self.type,
            }
        )

    def signature_valid(self) -> bool:
        """True iff the transaction is signed and the signature verifies.

        ``False`` for unsigned transactions and for signers whose key is of
        small order (anyone can "sign" for those).
        """
        if self.signer is None or self.signature is None:
            return False
        if self._signature_ok is None:
            ok = not is_weak_key(self.signer) and sigs.verify(
                self.signer, SIG_TAG_TX, self.sign_bytes(), self.signature
            )
            object.__setattr__(self, "_signature_ok", ok)
        return bool(self._signature_ok)

    # -- encoding ------------------------------------------------------------

    def to_obj(self) -> dict[str, Any]:
        """Plain JSON value; the payload in it is a fresh copy the caller may change."""
        return {
            "chain_id": self.chain_id,
            "payload": _thaw(self.payload),
            "signature": None if self.signature is None else to_hex(self.signature),
            "signer": None if self.signer is None else to_hex(self.signer),
            "type": self.type,
        }

    @classmethod
    def from_obj(cls, obj: Any) -> "Tx":
        if not isinstance(obj, dict) or set(obj) != _TX_KEYS:
            raise ValidationError("malformed transaction")
        return cls(
            chain_id=obj["chain_id"],
            type=obj["type"],
            payload=obj["payload"],
            signer=_optional_hex(obj["signer"], sigs.PUBLIC_KEY_BYTES, "signer"),
            signature=_optional_hex(obj["signature"], sigs.SIGNATURE_BYTES, "signature"),
        )

    def encode(self) -> bytes:
        """The canonical encoding; at most ``MAX_TX_BYTES`` long."""
        return self._encoded

    @classmethod
    def decode(cls, data: bytes) -> "Tx":
        """Decode exactly the bytes ``encode()`` produces; reject everything else."""
        tx = cls.from_obj(canonical_loads(data, max_bytes=MAX_TX_BYTES))
        if tx._encoded != bytes(data):  # unreachable while to_obj/from_obj mirror each other
            raise EncodingError("transaction encoding is not canonical")
        return tx


def unsigned_tx(chain_id: str, type: str, payload: dict[str, Any]) -> Tx:
    """A transaction with no sender (anonymous ballots authenticate themselves)."""
    return Tx(chain_id=chain_id, type=type, payload=payload)


def signed_tx(chain_id: str, type: str, payload: dict[str, Any], key: SigningKey) -> Tx:
    """A transaction signed by ``key``."""
    if not isinstance(key, SigningKey):
        raise ValidationError("signed_tx needs a SigningKey")
    draft = Tx(chain_id=chain_id, type=type, payload=payload, signer=key.public_key, signature=bytes(64))
    signature = key.sign(SIG_TAG_TX, draft.sign_bytes())
    return Tx(chain_id=chain_id, type=type, payload=draft.payload, signer=key.public_key, signature=signature)
