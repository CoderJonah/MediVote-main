// The transaction envelope, as medivote/chain/tx.py encodes it.
//
// A transaction is `(chain_id, type, payload)` plus, for everything except
// anonymous ballots, the Ed25519 key that sent it and its signature.  A
// ballot authenticates itself (its ring signature), so the transaction that
// carries it is unsigned: `signer` and `signature` are both null.
//
//     encode()    canonical JSON of {chain_id, payload, signature, signer, type}
//     txId        taggedHash("medivote/tx/id", encode())        names the bytes
//     contentId   taggedHash("medivote/tx/content", signBytes()) names the content
//
// where `signBytes()` is the canonical JSON of the same object without
// `signature`.  `txId` is what a block's `tx_root` commits to (the Merkle
// leaves are the transactions' encodings) and what an inclusion proof is
// about.
//
// What is ported: building unsigned transactions, and decoding any
// transaction's envelope to recompute its ids.  What is not: Ed25519.  This
// module cannot sign a transaction and does not verify a signature; a signed
// transaction decoded here is only known to be well formed.
//
// THE TWO LINES AN INTEGRATOR CHANGES if the ballot transaction's type name
// or payload shape differs are marked "INTEGRATOR" below.

import { canonicalBytes, canonicalLoads, fromHex, hasExactKeys, isPlainObject, taggedHash, toHex } from './codec.mjs';
import { ValidationError } from './election.mjs';
import { EncodingError } from './errors.mjs';
import { isBytes } from './hash.mjs';

export const MAX_TX_BYTES = 262144;
export const MAX_PAYLOAD_DEPTH = 16;
export const PUBLIC_KEY_BYTES = 32;
export const SIGNATURE_BYTES = 64;

/** The transaction type that carries a ballot. */
export const BALLOT_TX_TYPE = 'ballot_cast'; // INTEGRATOR (1 of 2): the type name
/**
 * The payload of a ballot transaction, from the ballot's `toObj()`:
 * `{ballot, election_id}`, the shape `medivote.election.txs.ballot_cast`
 * builds and the `ballot_cast` handler accepts (exactly these two keys; the
 * election id is the ballot's own).
 */
export const ballotPayload = (ballotObj) => ({ ballot: ballotObj, election_id: ballotObj.election_id }); // INTEGRATOR (2 of 2): the payload shape

const TAG_TX_ID = 'medivote/tx/id';
const TAG_TX_CONTENT = 'medivote/tx/content';
const CHAIN_ID_RE = /^[a-z0-9][a-z0-9-]{0,31}$/;
const TX_TYPE_RE = /^[a-z][a-z0-9_]{0,31}$/;
const TX_KEYS = ['chain_id', 'payload', 'signature', 'signer', 'type'];

/** True iff `value` is a valid chain id: ^[a-z0-9][a-z0-9-]{0,31}$. */
export function isChainId(value) {
  return typeof value === 'string' && CHAIN_ID_RE.test(value);
}

/** True iff `value` is a valid transaction type: ^[a-z][a-z0-9_]{0,31}$. */
export function isTxType(value) {
  return typeof value === 'string' && TX_TYPE_RE.test(value);
}

/** Deep, frozen copy of a JSON value, bounded in depth like the Python `_freeze`. */
function freeze(value, depth) {
  if (depth > MAX_PAYLOAD_DEPTH) throw new ValidationError('transaction payload is nested too deeply');
  if (Array.isArray(value)) return Object.freeze(Array.from(value, (item) => freeze(item, depth + 1)));
  if (isPlainObject(value)) {
    const copy = {};
    for (const key of Object.keys(value)) copy[key] = freeze(value[key], depth + 1);
    return Object.freeze(copy);
  }
  return value; // scalars are immutable; anything that is not JSON is rejected by the codec
}

function thaw(value) {
  if (Array.isArray(value)) return value.map(thaw);
  if (isPlainObject(value)) {
    const copy = {};
    for (const key of Object.keys(value)) copy[key] = thaw(value[key]);
    return copy;
  }
  return value;
}

function optionalHex(value, length, what) {
  if (value === null) return null;
  try {
    return fromHex(value, length);
  } catch (error) {
    if (error instanceof EncodingError) throw new ValidationError(`malformed transaction ${what}`);
    throw error;
  }
}

/**
 * One transaction.  Immutable: the payload is deep-copied and frozen when the
 * transaction is built, and the ids are computed once from that copy.
 */
export class Tx {
  #encoded;
  #txId;
  #signer;
  #signature;

  /** `signer` and `signature` are Uint8Arrays given together, or both null (the default). */
  constructor(chainId, type, payload, signer = null, signature = null) {
    if (!isChainId(chainId)) throw new ValidationError('invalid chain id');
    if (!isTxType(type)) throw new ValidationError('invalid transaction type');
    if (!isPlainObject(payload)) throw new ValidationError('a transaction payload must be an object');
    if ((signer === null) !== (signature === null)) {
      throw new ValidationError('signer and signature must be given together');
    }
    if (signer !== null && (!isBytes(signer) || signer.length !== PUBLIC_KEY_BYTES)) {
      throw new ValidationError('a transaction signer is a 32-byte public key');
    }
    if (signature !== null && (!isBytes(signature) || signature.length !== SIGNATURE_BYTES)) {
      throw new ValidationError('a transaction signature is 64 bytes');
    }
    this.chainId = chainId;
    this.type = type;
    this.payload = freeze(payload, 0);
    this.#signer = signer === null ? null : Uint8Array.from(signer);
    this.#signature = signature === null ? null : Uint8Array.from(signature);
    let encoded;
    try {
      encoded = canonicalBytes(this.toObj());
    } catch (error) {
      if (error instanceof EncodingError) {
        throw new ValidationError(`transaction payload has no canonical encoding: ${error.message}`);
      }
      throw error;
    }
    if (encoded.length > MAX_TX_BYTES) throw new ValidationError('transaction is larger than MAX_TX_BYTES');
    this.#encoded = encoded;
    this.#txId = taggedHash(TAG_TX_ID, encoded);
    Object.freeze(this);
  }

  get signer() {
    return this.#signer === null ? null : Uint8Array.from(this.#signer);
  }

  get signature() {
    return this.#signature === null ? null : Uint8Array.from(this.#signature);
  }

  get isSigned() {
    return this.#signer !== null;
  }

  /** 32-byte identifier: a tagged hash of `encode()`. */
  get txId() {
    return Uint8Array.from(this.#txId);
  }

  /** 32-byte identifier of what the transaction says: a tagged hash of `signBytes()`. */
  get contentId() {
    return taggedHash(TAG_TX_CONTENT, this.signBytes());
  }

  /** The bytes a signer signs: everything except the signature itself. */
  signBytes() {
    return canonicalBytes({
      chain_id: this.chainId,
      payload: this.payload,
      signer: this.#signer === null ? null : toHex(this.#signer),
      type: this.type,
    });
  }

  /** Plain JSON value; the payload in it is a fresh copy the caller may change. */
  toObj() {
    return {
      chain_id: this.chainId,
      payload: thaw(this.payload),
      signature: this.#signature === null ? null : toHex(this.#signature),
      signer: this.#signer === null ? null : toHex(this.#signer),
      type: this.type,
    };
  }

  /** The canonical encoding (a fresh copy); at most MAX_TX_BYTES long. */
  encode() {
    return Uint8Array.from(this.#encoded);
  }

  /** Lower-case hex of `encode()`: what `POST /v1/txs` takes. */
  toHex() {
    return toHex(this.#encoded);
  }

  /** Strict: the exact key set; throws ValidationError for anything else. */
  static fromObj(obj) {
    if (!hasExactKeys(obj, TX_KEYS)) throw new ValidationError('malformed transaction');
    return new Tx(
      obj.chain_id,
      obj.type,
      obj.payload,
      optionalHex(obj.signer, PUBLIC_KEY_BYTES, 'signer'),
      optionalHex(obj.signature, SIGNATURE_BYTES, 'signature'),
    );
  }

  /** Decode exactly the bytes `encode()` produces; reject everything else. */
  static decode(data) {
    return Tx.fromObj(canonicalLoads(data, MAX_TX_BYTES));
  }
}

/** A transaction with no sender (anonymous ballots authenticate themselves). */
export function unsignedTx(chainId, type, payload) {
  return new Tx(chainId, type, payload);
}

/**
 * The unsigned transaction that casts a ballot.
 *
 * `ballotObj` is the ballot's `toObj()`.  `type` and `payload` default to
 * BALLOT_TX_TYPE and `ballotPayload(ballotObj)`, the two lines marked
 * INTEGRATOR above.
 */
export function ballotTx(chainId, ballotObj, type = BALLOT_TX_TYPE, payload = ballotPayload(ballotObj)) {
  return unsignedTx(chainId, type, payload);
}
