// A small client for a MediVote node's HTTP interface that checks what it is
// told wherever it can, and says what it could not check.
//
// What can be checked, and against what
// --------------------------------------
// The voter loads the chain's genesis file (from a source they trust, not
// from the node).  From there:
//
// * A block header is authentic if a commit for its hash carries valid
//   Ed25519 signatures of genesis validators holding more than two thirds of
//   the voting power (`verifyCommit`, the rules of chain/commit.py).
// * A transaction is in a block if its inclusion proof leads to that
//   header's `tx_root` (`merkle.verifyMerkleProof` over the transaction's
//   bytes).
// * A state entry (the election key, a ring, a used key image) is what the
//   node says if its state proof leads to a header's `state_root`.
// * An election definition is the one the voter named if its recomputed id
//   equals the id the voter typed.  This needs no chain at all.
//
// Every answer of `NodeClient` therefore carries `checks`: a list of
// `{what, ok, detail}` where `ok` is `true` (verified here), `false` (the
// check FAILED: the node's answer is wrong or forged) or `null` (could not
// be verified, with the reason in `detail`).  Nothing is silently trusted,
// and nothing unverified is reported as verified.
//
// What is never verifiable here: that the validators are honest (a commit
// only shows that more than two thirds of the voting power signed), that the
// genesis file is the right one (compare its hash with a published one), and
// anything about the node's answers that the paths below do not prove, such
// as `status` and `ballot_count`.
//
// THE NODE'S PATHS AND THE STATE KEYS are in the two tables below and nowhere
// else.  The chain routes (`status`, `block`, `submitTx`, `tx`, `state`) are
// those of medivote/node/rpc.py and are tested against a running node
// (tests/interop/test_js_node_interop.py).  The election routes answer
// `{"height": h, "data": view}` with the views of
// medivote/election/queries.py; `height` is the block whose state the view
// was read from.
//
// What the node sends, and what this client makes of it:
//
// * `GET /v1/blocks/<h>` -> `{block, commit}`: the hex of `Block.encode()`
//   (canonical JSON of `{header, last_commit, txs}`) and the hex of the
//   commit's canonical JSON.  Both are decoded strictly here.
// * `GET /v1/txs/<id>` -> `{height, index, proof, tx}`: `proof` is the list
//   of hex hashes of the audit path under the header's `tx_root`.
// * `GET /v1/state?key=` -> `{height, key, proof, state_root, value}`:
//   `proof` is a `StateProof` object under the `state_root` of block
//   `height`, or `null` with `value` `null` when the state has no such key
//   (which cannot be proved).  `state_root` and `value` are the node's words
//   and are not used: the root comes from the verified header and the value
//   from the proof.
// * `GET /v1/elections/<id>/explanation` -> `{height, data}` with the
//   explanation of the count as Python wrote it, 404 until the election is
//   tallied.  Its sentences cannot be checked here; its numbers are compared
//   with the proved result by whoever shows it.
// * An error is `{"error": {"code", "message"}}` with an HTTP status of 400
//   and above; `not_found` with 404 for what the chain does not have.
//
// Ed25519 comes from Web Crypto (`crypto.subtle`, algorithm "Ed25519").  A
// browser without it cannot check commits: `verifyCommit` then answers
// `null`, never `true`.

import { canonicalBytes, canonicalLoads, fromHex, hasExactKeys, hashObj, isPlainObject, taggedHash, toHex } from './codec.mjs';
import { ElectionConfig, ValidationError, isWeakPublicKey } from './election.mjs';
import { EncodingError, MediVoteError } from './errors.mjs';
import { Point } from './group.mjs';
import { bytesEqual, concatBytes, isBytes, utf8 } from './hash.mjs';
import { verifyMerkleProof } from './merkle.mjs';
import { Tx, isChainId } from './tx.mjs';

// -- the two tables an integrator may have to change ------------------------------------

/** Every path of the node's HTTP interface this client uses. */
export const PATHS = Object.freeze({
  status: () => '/v1/status',
  block: (height) => `/v1/blocks/${height}`,
  submitTx: () => '/v1/txs',
  tx: (txIdHex) => `/v1/txs/${txIdHex}`,
  state: (key) => `/v1/state?key=${encodeURIComponent(key)}`,
  elections: () => '/v1/elections',
  election: (idHex) => `/v1/elections/${idHex}`,
  ceremony: (idHex) => `/v1/elections/${idHex}/ceremony`,
  roll: (idHex) => `/v1/elections/${idHex}/roll`,
  ring: (idHex, index) => `/v1/elections/${idHex}/rings/${index}`,
  ballots: (idHex, start, limit) => `/v1/elections/${idHex}/ballots?start=${start}&limit=${limit}`,
  decryption: (idHex, start, limit) => `/v1/elections/${idHex}/decryption?start=${start}&limit=${limit}`,
  positions: (idHex, first, limit) => `/v1/elections/${idHex}/positions?first=${first}&limit=${limit}`,
  result: (idHex) => `/v1/elections/${idHex}/result`,
  explanation: (idHex) => `/v1/elections/${idHex}/explanation`,
});

/**
 * Most entries one page of ballots, decryption batches or positions may ask
 * for: the node's own limit (`MAX_LIMIT` of medivote/node/routes.py), so that
 * a page this client accepts is never one the node refuses.
 */
export const MAX_PAGE = 512;

/** The state keys this client asks proofs for (medivote/election/schema.py). */
export const STATE_KEYS = Object.freeze({
  electionKey: (idHex) => `election/${idHex}/key`, // {"election_key": hex66, "verification_keys": [...]}
  ring: (idHex, index) => `election/${idHex}/ring/${String(index).padStart(8, '0')}`, // [hex66, ...]
  image: (idHex, imageHex) => `election/${idHex}/image/${imageHex}`, // the index of the ballot
  result: (idHex) => `election/${idHex}/result`, // the result object, once tallied
});

export const HASH_BYTES = 32;
export const PUBLIC_KEY_BYTES = 32;
export const SIGNATURE_BYTES = 64;
export const MAX_VALIDATORS = 200;
export const MAX_POWER = 1000000;
export const MAX_ADMINS = 16;
export const MAX_ROUND = 2 ** 31 - 1;
export const MAX_GENESIS_BYTES = 1024 * 1024;
export const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
export const MAX_STATE_VALUE_BYTES = 1024 * 1024;
export const DEFAULT_TIMEOUT_MS = 20000;

const TAG_GENESIS = 'medivote/genesis';
const TAG_VALIDATORS = 'medivote/validators';
const TAG_HEADER = 'medivote/block/header';
const TAG_VOTE_SIGNATURE = 'medivote/sig/consensus/vote';
const GENESIS_KEYS = ['admins', 'chain_id', 'genesis_time_ms', 'params', 'validators'];
/**
 * The chain parameters of a genesis document (medivote/chain/genesis.py
 * `ChainParams`): the ones every document has, and the ones that are written
 * only when they are set.  A light client uses none of them, but the document
 * is decoded strictly, so both lists must be exactly Python's
 * (tests/integration/test_web_against_node.py fails when they are not).
 */
export const PARAM_KEYS = Object.freeze(['block_interval_ms', 'max_block_bytes', 'max_clock_drift_ms', 'max_tx_bytes', 'max_txs_per_block']);
export const OPTIONAL_PARAM_KEYS = Object.freeze(['max_block_cost']);
/** The largest `max_block_cost` a genesis document may set (`MAX_BLOCK_COST_LIMIT` in Python); the smallest is 1. */
export const MAX_BLOCK_COST = 1000000000;
const HEADER_KEYS = [
  'chain_id',
  'height',
  'last_commit_hash',
  'prev_hash',
  'proposer',
  'state_root',
  'time_ms',
  'tx_root',
  'validators_hash',
];
const COMMIT_KEYS = ['block_hash', 'height', 'round', 'signatures'];
const STATE_PROOF_KEYS = ['index', 'key', 'path', 'size', 'value'];
const BLOCK_KEYS = ['header', 'last_commit', 'txs'];
const VIEW_KEYS = ['data', 'height'];
const MAX_BLOCK_TXS = 100000;
const MAX_PROOF_PATH = 64;

/** The node answered with an error, or with something that is not an answer. */
export class ApiError extends MediVoteError {
  constructor(message, { status = null, code = null } = {}) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

/** A genesis document, header, commit or proof is malformed (medivote.errors.ChainError). */
export class ChainError extends MediVoteError {}

const isInt = (value, low, high) => Number.isSafeInteger(value) && value >= low && value <= high;

function hexField(value, length, what) {
  try {
    return fromHex(value, length);
  } catch (error) {
    if (error instanceof EncodingError) throw new ChainError(`malformed ${what}`);
    throw error;
  }
}

/** Byte-wise comparison of two equally long Uint8Arrays: negative, zero or positive. */
function compareBytes(a, b) {
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return 0;
}

// -- one check ------------------------------------------------------------------------------

/** One line of a `checks` list.  `ok`: true verified, false FAILED, null could not be verified. */
export function check(what, ok, detail = '') {
  return Object.freeze({ what, ok, detail });
}

/** "verified", "FAILED" or "not verified": words, so that no colour is needed to tell them apart. */
export function checkWord(ok) {
  return ok === true ? 'verified' : ok === false ? 'FAILED' : 'not verified';
}

/** True iff no check failed.  (Unverified ones do not fail; show them.) */
export function noneFailed(checks) {
  return checks.every((item) => item.ok !== false);
}

// -- the genesis document -------------------------------------------------------------------

/**
 * The `params` of a genesis document: every required key, any of the optional
 * ones, and nothing else; all of them integers.  An optional parameter is
 * absent or a number, never `null` (one encoding, as in Python).  Throws ChainError.
 */
function checkParams(params) {
  if (!isPlainObject(params)) throw new ChainError('malformed chain parameters');
  const optional = OPTIONAL_PARAM_KEYS.filter((key) => Object.hasOwn(params, key));
  if (!hasExactKeys(params, [...PARAM_KEYS, ...optional]) || !PARAM_KEYS.every((key) => isInt(params[key], 0, Number.MAX_SAFE_INTEGER))) {
    throw new ChainError('malformed chain parameters');
  }
  if (Object.hasOwn(params, 'max_block_cost') && !isInt(params.max_block_cost, 1, MAX_BLOCK_COST)) {
    throw new ChainError('max_block_cost must be a number of at least 1, or absent');
  }
}

/**
 * The parts of a genesis document a light client needs: the chain id and the
 * validator set.  Decoding is strict (canonical JSON, exact key sets, keys in
 * canonical order, no small-order keys, no duplicates).
 */
export class Genesis {
  constructor(chainId, validators, hash, validatorsHash) {
    this.chainId = chainId;
    /** `[{publicKey: Uint8Array, power, name}]`, sorted by public key. */
    this.validators = Object.freeze(validators.map((v) => Object.freeze(v)));
    this.hash = hash;
    this.validatorsHash = validatorsHash;
    this.totalPower = validators.reduce((sum, v) => sum + v.power, 0);
    /** Smallest power that is strictly more than two thirds of the total. */
    this.quorumPower = Math.floor((this.totalPower * 2) / 3) + 1;
    Object.freeze(this);
  }

  /** Voting power of the validator with this key; 0 if there is none. */
  powerOf(publicKey) {
    const found = this.validators.find((v) => bytesEqual(v.publicKey, publicKey));
    return found ? found.power : 0;
  }

  /** Decode the bytes of a genesis file.  Throws ChainError. */
  static decode(data) {
    if (!isBytes(data)) throw new ChainError('a genesis document is bytes');
    let obj;
    try {
      obj = canonicalLoads(data, MAX_GENESIS_BYTES);
    } catch (error) {
      if (error instanceof EncodingError) throw new ChainError(`the genesis document is not canonical JSON: ${error.message}`);
      throw error;
    }
    if (!hasExactKeys(obj, GENESIS_KEYS)) throw new ChainError('malformed genesis document');
    if (!isChainId(obj.chain_id)) throw new ChainError('invalid chain id');
    if (!isInt(obj.genesis_time_ms, 0, Number.MAX_SAFE_INTEGER)) throw new ChainError('malformed genesis time');
    checkParams(obj.params);
    if (!Array.isArray(obj.admins) || obj.admins.length < 1 || obj.admins.length > MAX_ADMINS) {
      throw new ChainError('malformed administrator list');
    }
    const admins = obj.admins.map((item) => hexField(item, PUBLIC_KEY_BYTES, 'administrator key'));
    for (let i = 0; i < admins.length; i++) {
      if (isWeakPublicKey(admins[i])) throw new ChainError('an administrator key is a small-order point');
      if (i > 0 && compareBytes(admins[i - 1], admins[i]) >= 0) throw new ChainError('administrator keys are not sorted and distinct');
    }
    if (!Array.isArray(obj.validators) || obj.validators.length < 1 || obj.validators.length > MAX_VALIDATORS) {
      throw new ChainError('a chain needs between 1 and 200 validators');
    }
    const validators = obj.validators.map((item) => {
      if (!hasExactKeys(item, ['name', 'power', 'public_key'])) throw new ChainError('malformed validator');
      const publicKey = hexField(item.public_key, PUBLIC_KEY_BYTES, 'validator key');
      if (isWeakPublicKey(publicKey)) throw new ChainError('a validator key is a small-order point');
      if (!isInt(item.power, 1, MAX_POWER)) throw new ChainError('validator power out of range');
      if (typeof item.name !== 'string' || Array.from(item.name).length > 64) throw new ChainError('validator name too long');
      return { publicKey, power: item.power, name: item.name };
    });
    for (let i = 1; i < validators.length; i++) {
      if (compareBytes(validators[i - 1].publicKey, validators[i].publicKey) >= 0) {
        throw new ChainError('validators are not sorted by key and distinct');
      }
    }
    return new Genesis(obj.chain_id, validators, taggedHash(TAG_GENESIS, data), hashObj(TAG_VALIDATORS, obj.validators));
  }
}

// -- headers and commits ------------------------------------------------------------------------

/** A block header (chain/block.py `Header`), with its hash. */
export class Header {
  constructor(obj, fields) {
    Object.assign(this, fields);
    /** The block hash: a tagged hash of the canonical header. */
    this.hash = hashObj(TAG_HEADER, obj);
    Object.freeze(this);
  }

  /** Strict decoding; throws ChainError. */
  static fromObj(obj) {
    if (!hasExactKeys(obj, HEADER_KEYS)) throw new ChainError('malformed block header');
    if (!isChainId(obj.chain_id)) throw new ChainError('invalid chain id in block header');
    if (!isInt(obj.height, 1, Number.MAX_SAFE_INTEGER)) throw new ChainError('block height must be an integer of at least 1');
    if (!isInt(obj.time_ms, 0, Number.MAX_SAFE_INTEGER)) throw new ChainError('block time must be a non-negative integer');
    return new Header(obj, {
      chainId: obj.chain_id,
      height: obj.height,
      timeMs: obj.time_ms,
      prevHash: hexField(obj.prev_hash, HASH_BYTES, 'header field prev_hash'),
      txRoot: hexField(obj.tx_root, HASH_BYTES, 'header field tx_root'),
      stateRoot: hexField(obj.state_root, HASH_BYTES, 'header field state_root'),
      validatorsHash: hexField(obj.validators_hash, HASH_BYTES, 'header field validators_hash'),
      proposer: hexField(obj.proposer, PUBLIC_KEY_BYTES, 'header field proposer'),
      lastCommitHash: hexField(obj.last_commit_hash, HASH_BYTES, 'header field last_commit_hash'),
    });
  }
}

/** Strictly decode a commit object (chain/commit.py `Commit.from_obj`); throws ChainError. */
export function decodeCommit(obj) {
  if (!hasExactKeys(obj, COMMIT_KEYS)) throw new ChainError('malformed commit');
  if (!Array.isArray(obj.signatures) || obj.signatures.length > MAX_VALIDATORS) throw new ChainError('malformed commit signatures');
  if (!isInt(obj.height, 0, Number.MAX_SAFE_INTEGER) || !isInt(obj.round, 0, MAX_ROUND)) {
    throw new ChainError('malformed commit height or round');
  }
  const signatures = obj.signatures.map((item) => {
    if (!hasExactKeys(item, ['signature', 'validator'])) throw new ChainError('malformed commit signature');
    return Object.freeze({
      validator: hexField(item.validator, PUBLIC_KEY_BYTES, 'commit signature'),
      signature: hexField(item.signature, SIGNATURE_BYTES, 'commit signature'),
    });
  });
  return Object.freeze({
    height: obj.height,
    round: obj.round,
    blockHash: hexField(obj.block_hash, HASH_BYTES, 'commit'),
    signatures: Object.freeze(signatures),
  });
}

/** The canonical bytes a validator signs to precommit a block (chain/commit.py `vote_sign_bytes`). */
export function precommitSignBytes(chainId, height, round, blockHash) {
  return canonicalBytes({ block_hash: toHex(blockHash), chain_id: chainId, height, round, type: 'precommit' });
}

const isCommitEntry = (entry) =>
  Boolean(entry) && isBytes(entry.validator) && entry.validator.length === PUBLIC_KEY_BYTES && isBytes(entry.signature) && entry.signature.length === SIGNATURE_BYTES;

/** True, false, or null when this platform has no Ed25519 in Web Crypto. */
async function ed25519Verify(publicKey, digest, signature) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return null;
  let key;
  try {
    key = await subtle.importKey('raw', publicKey, { name: 'Ed25519' }, false, ['verify']);
  } catch (error) {
    // No Ed25519 here (NotSupportedError), or bytes that are not a key at all (DataError).
    return error?.name === 'NotSupportedError' ? null : false;
  }
  try {
    return (await subtle.verify({ name: 'Ed25519' }, key, signature, digest)) === true;
  } catch (error) {
    return error?.name === 'NotSupportedError' ? null : false;
  }
}

/**
 * Does `commit` (from `decodeCommit`) finalise the block `header` under the
 * genesis validators?  Resolves to `true`, `false`, or `null` when Ed25519
 * is not available here (nothing could be checked).
 *
 * The rules of `commit_finalises` and `verify_commit`: the header is of this
 * chain and names the genesis validator set; the commit is for this height
 * and this block hash; signatures strictly ascending by validator key (so no
 * duplicates, and never more of them than validators); every signer a
 * validator; every signature valid over the
 * precommit for exactly this chain, height, round and block; and the signers
 * together hold a quorum.  The validator set is the genesis one: this chain
 * does not change validators.
 */
export async function verifyCommit(commit, header, genesis) {
  if (!(genesis instanceof Genesis) || !(header instanceof Header)) return false;
  if (!commit || !Array.isArray(commit.signatures) || !isBytes(commit.blockHash)) return false;
  if (header.chainId !== genesis.chainId || !bytesEqual(header.validatorsHash, genesis.validatorsHash)) return false;
  if (commit.height !== header.height || !bytesEqual(commit.blockHash, header.hash)) return false;
  if (!isInt(commit.round, 0, MAX_ROUND)) return false;
  const digest = taggedHash(TAG_VOTE_SIGNATURE, precommitSignBytes(genesis.chainId, commit.height, commit.round, commit.blockHash));
  let power = 0;
  let previous = null;
  for (const entry of commit.signatures) {
    if (!isCommitEntry(entry)) return false;
    if (previous !== null && compareBytes(previous, entry.validator) >= 0) return false; // unsorted or duplicate
    previous = entry.validator;
    const validatorPower = genesis.powerOf(entry.validator);
    if (validatorPower === 0 || isWeakPublicKey(entry.validator)) return false;
    const valid = await ed25519Verify(entry.validator, digest, entry.signature);
    if (valid === null) return null;
    if (!valid) return false;
    power += validatorPower;
  }
  return power >= genesis.quorumPower;
}

// -- proofs ---------------------------------------------------------------------------------------

function isStateKey(key) {
  return typeof key === 'string' && /^[\x20-\x7e]{1,256}$/.test(key);
}

/**
 * Strictly decode a state proof object `{index, key, path, size, value}`
 * (chain/state.py `StateProof`).  Throws ChainError.
 */
export function decodeStateProof(obj) {
  if (!hasExactKeys(obj, STATE_PROOF_KEYS)) throw new ChainError('malformed state proof');
  if (!isStateKey(obj.key)) throw new ChainError('malformed state proof key');
  if (!isInt(obj.index, 0, 2 ** 32) || !isInt(obj.size, 0, 2 ** 32)) throw new ChainError('malformed state proof position');
  if (!Array.isArray(obj.path) || obj.path.length > MAX_PROOF_PATH) throw new ChainError('malformed state proof path');
  if (typeof obj.value !== 'string' || obj.value.length > 2 * MAX_STATE_VALUE_BYTES) throw new ChainError('malformed state proof value');
  const value = hexField(obj.value, null, 'state proof value');
  let decoded;
  try {
    decoded = canonicalLoads(value, MAX_STATE_VALUE_BYTES);
  } catch (error) {
    if (error instanceof EncodingError) throw new ChainError('state proof value is not canonical JSON');
    throw error;
  }
  return Object.freeze({
    key: obj.key,
    value,
    decodedValue: decoded,
    index: obj.index,
    size: obj.size,
    path: obj.path.map((item) => hexField(item, HASH_BYTES, 'state proof path')),
  });
}

/** True iff `proof` (from `decodeStateProof`) shows `key -> value` under `stateRoot`.  Never throws. */
export function verifyStateProof(proof, stateRoot) {
  if (!proof || !isStateKey(proof.key) || !isBytes(proof.value) || !Array.isArray(proof.path)) return false;
  // The leaf is canonical_bytes([key, value]) with the value's own canonical bytes inside.
  const leaf = concatBytes(utf8('['), canonicalBytes(proof.key), utf8(','), proof.value, utf8(']'));
  return verifyMerkleProof(stateRoot, leaf, proof.index, proof.size, proof.path);
}

/**
 * The audit path of a transaction from what `GET /v1/txs/<id>` calls
 * `proof`: an array of hex hashes (the size then comes from the block's own
 * transaction list), or an object `{path, size}`.  Throws ChainError.
 */
export function decodeTxProof(proof, blockTxCount) {
  const path = Array.isArray(proof) ? proof : isPlainObject(proof) ? proof.path : null;
  const size = Array.isArray(proof) ? blockTxCount : isPlainObject(proof) && 'size' in proof ? proof.size : blockTxCount;
  if (!Array.isArray(path) || path.length > MAX_PROOF_PATH) throw new ChainError('malformed transaction proof');
  if (!isInt(size, 1, 2 ** 32)) throw new ChainError('malformed transaction proof size');
  if (blockTxCount !== null && blockTxCount !== size) throw new ChainError('the proof and the block disagree about the number of transactions');
  return { size, path: path.map((item) => hexField(item, HASH_BYTES, 'transaction proof')) };
}

// -- the client -------------------------------------------------------------------------------------

/**
 * The origin of a node address, or throw ApiError.  Only `http://` and
 * `https://` URLs with nothing after the host: no path, query, fragment or
 * credentials (a node is addressed by its origin).
 */
export function nodeOrigin(address) {
  let url;
  try {
    url = new URL(typeof address === 'string' ? address.trim() : '');
  } catch (error) {
    throw new ApiError('the node address is not a URL (for example https://node.example:8443)');
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new ApiError('the node address must start with https:// or http://');
  if (url.username || url.password) throw new ApiError('the node address must not contain a user name or password');
  if ((url.pathname !== '/' && url.pathname !== '') || url.search || url.hash) {
    throw new ApiError('the node address is only a scheme, a host and a port');
  }
  return url.origin;
}

const HEX64 = /^[0-9a-f]{64}$/;
const HEX66 = /^0[23][0-9a-f]{64}$/;

/** A compressed, finite group element in lower-case hex, or ChainError(`message`). */
function pointField(hex, message) {
  let point;
  try {
    point = Point.fromHex(hex);
  } catch (error) {
    point = null; // not a string, not lower-case hex of the right length, not on the curve, or the point at infinity
  }
  if (point === null) throw new ChainError(message);
  return point;
}

/** The canonical JSON value inside a hex string the node sent, or ChainError. */
function canonicalHex(hex, what) {
  if (typeof hex !== 'string' || hex.length > 2 * MAX_RESPONSE_BYTES) throw new ChainError(`the node sent no ${what}`);
  try {
    return canonicalLoads(fromHex(hex), MAX_RESPONSE_BYTES);
  } catch (error) {
    if (error instanceof EncodingError) throw new ChainError(`the node sent a malformed ${what}`);
    throw error;
  }
}

function requirePage(first, limit) {
  if (!isInt(first, 0, Number.MAX_SAFE_INTEGER)) throw new ApiError('a page starts at a non-negative integer');
  if (!isInt(limit, 1, MAX_PAGE)) throw new ApiError(`a page holds between 1 and ${MAX_PAGE} entries`);
}

function requireId(value, what) {
  if (typeof value !== 'string' || !HEX64.test(value)) throw new ApiError(`${what} must be 64 lower-case hex characters`);
  return value;
}

export class NodeClient {
  #fetch;
  #headers = new Map(); // height -> Promise<{header, txCount, checks}>

  /**
   * `address`: the node's origin.  `options.genesis`: a `Genesis`, without
   * which no block can be verified.  `options.fetch`: the fetch function
   * (tests pass a fake one).
   */
  constructor(address, options = {}) {
    const { genesis = null, fetch = globalThis.fetch, timeoutMs = DEFAULT_TIMEOUT_MS } = options ?? {};
    this.origin = nodeOrigin(address);
    if (genesis !== null && !(genesis instanceof Genesis)) throw new ApiError('genesis must be a Genesis');
    if (typeof fetch !== 'function') throw new ApiError('no fetch function');
    this.genesis = genesis;
    this.timeoutMs = timeoutMs;
    this.#fetch = fetch;
  }

  /** One request; resolves to the decoded JSON body.  Rejects with ApiError. */
  async request(path, body = undefined) {
    const init = {
      method: body === undefined ? 'GET' : 'POST',
      headers: body === undefined ? { accept: 'application/json' } : { accept: 'application/json', 'content-type': 'application/json' },
      credentials: 'omit',
      cache: 'no-store',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
    };
    if (body !== undefined) init.body = JSON.stringify(body);
    if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') init.signal = AbortSignal.timeout(this.timeoutMs);
    let response;
    let text;
    try {
      response = await this.#fetch(this.origin + path, init);
      text = await response.text();
    } catch (error) {
      throw new ApiError('the node could not be reached');
    }
    if (typeof text !== 'string' || text.length > MAX_RESPONSE_BYTES) throw new ApiError('the node sent too much', { status: response.status });
    let data;
    try {
      data = JSON.parse(text);
    } catch (error) {
      throw new ApiError('the node did not answer with JSON', { status: response.status });
    }
    if (!response.ok || (isPlainObject(data) && isPlainObject(data.error) && Object.keys(data).length === 1)) {
      const error = isPlainObject(data) && isPlainObject(data.error) ? data.error : {};
      const code = typeof error.code === 'string' ? error.code.slice(0, 64) : null;
      const message = typeof error.message === 'string' ? error.message.slice(0, 300) : `HTTP status ${response.status}`;
      throw new ApiError(message, { status: response.status, code });
    }
    if (!isPlainObject(data)) throw new ApiError('the node answered with something that is not an object', { status: response.status });
    return data;
  }

  /** `GET /v1/status`, as the node says it: nothing in it is verified. */
  async status() {
    return this.request(PATHS.status());
  }

  /**
   * The header of block `height` with the checks made on it:
   * `{header, txCount, checks}`.  Cached per height once fetched.
   * Rejects with ApiError or ChainError if the node's answer is malformed.
   */
  header(height) {
    if (!isInt(height, 1, Number.MAX_SAFE_INTEGER)) return Promise.reject(new ApiError('a block height is a positive integer'));
    if (!this.#headers.has(height)) {
      const promise = this.#fetchHeader(height);
      this.#headers.set(height, promise);
      promise.catch(() => this.#headers.delete(height));
    }
    return this.#headers.get(height);
  }

  async #fetchHeader(height) {
    const data = await this.request(PATHS.block(height));
    // The node sends the hex of the block's canonical bytes and of its
    // commit's canonical bytes (medivote/node/rpc.py).
    const block = canonicalHex(data.block, 'block');
    if (!hasExactKeys(block, BLOCK_KEYS)) throw new ChainError('the node sent a malformed block');
    if (!Array.isArray(block.txs) || block.txs.length > MAX_BLOCK_TXS) throw new ChainError('the node sent a malformed block');
    const header = Header.fromObj(block.header);
    if (header.height !== height) throw new ChainError('the node sent another block than the one asked for');
    const txCount = block.txs.length;
    const what = `block ${height} is signed by the validators of the genesis file`;
    let result;
    if (this.genesis === null) {
      result = check(what, null, 'no genesis file loaded');
    } else if (data.commit === null || data.commit === undefined) {
      result = check(what, null, 'the node sent no commit for this block');
    } else {
      const ok = await verifyCommit(decodeCommit(canonicalHex(data.commit, 'commit')), header, this.genesis);
      const detail =
        ok === null
          ? 'this browser has no Ed25519 in Web Crypto'
          : ok
            ? `more than two thirds of the voting power signed (needs ${this.genesis.quorumPower} of ${this.genesis.totalPower})`
            : 'the commit does not finalise this block under the genesis validators';
      result = check(what, ok, detail);
    }
    return { header, txCount, checks: [result] };
  }

  /**
   * A proof for one state key, checked against a block header:
   * `{value, height, checks}` where `value` is the decoded JSON value, or
   * `{value: null, checks}` with one unverified check when the node offers no
   * proof (`absent: true` when the node says the chain has no such entry).
   * `GET /v1/state?key=` answers `{height, key, proof, state_root, value}`,
   * the proof being under the `state_root` of block `height`.  Only `height`,
   * `key` and `proof` are used: the value is the one inside the proof, and
   * the root is the one in the header, which is checked against its commit.
   */
  async state(key) {
    const what = `state entry ${key.length > 60 ? key.slice(0, 57) + '...' : key}`;
    let data;
    try {
      data = await this.request(PATHS.state(key));
    } catch (error) {
      if (!(error instanceof ApiError)) throw error;
      return { value: null, height: null, checks: [check(what, null, `the node gave no proof (${error.message})`)] };
    }
    if (data.key !== undefined && data.key !== key) throw new ChainError('the node answered for another state key');
    if (data.proof === null || data.proof === undefined) {
      // The state has no such entry, says the node.  A Merkle proof cannot
      // show absence, so this is the node's word and nothing more.
      const height = isInt(data.height, 0, Number.MAX_SAFE_INTEGER) ? data.height : null;
      return {
        value: null,
        height,
        absent: true,
        checks: [check(what, null, 'the node says the chain has no such entry (absence cannot be proved)')],
      };
    }
    const proof = decodeStateProof(data.proof);
    if (proof.key !== key) throw new ChainError('the node sent a proof for another state key');
    if (!isInt(data.height, 1, Number.MAX_SAFE_INTEGER)) throw new ChainError('the node sent a state proof without a block height');
    const { header, checks } = await this.header(data.height);
    const ok = verifyStateProof(proof, header.stateRoot);
    return {
      value: proof.decodedValue,
      height: header.height,
      checks: [check(what, ok, ok ? `proved under the state root of block ${header.height}` : 'the proof does not lead to the state root'), ...checks],
    };
  }

  /**
   * `POST /v1/txs`.  `tx` is a `Tx`; resolves to `{txId, contentId}` (hex)
   * as computed here.  Rejects with ApiError if the node names other ids
   * than the ones this transaction has.
   */
  async submitTx(tx) {
    if (!(tx instanceof Tx)) throw new ApiError('not a transaction');
    const txId = toHex(tx.txId);
    const contentId = toHex(tx.contentId);
    const data = await this.request(PATHS.submitTx(), { tx: tx.toHex() });
    if (data.tx_id !== txId || data.content_id !== contentId) {
      throw new ApiError('the node answered with the ids of another transaction');
    }
    return { txId, contentId };
  }

  /**
   * Where the transaction `txIdHex` is on the chain, with its checks:
   * `{found: false}` when the node does not know it (yet), else
   * `{found: true, height, index, tx, checks}`.  The checks: the bytes are
   * the transaction with this id; the inclusion proof leads to the block's
   * `tx_root`; the block is signed by the genesis validators.
   */
  async tx(txIdHex) {
    requireId(txIdHex, 'a transaction id');
    let data;
    try {
      data = await this.request(PATHS.tx(txIdHex));
    } catch (error) {
      if (error instanceof ApiError && (error.status === 404 || error.code === 'not_found')) return { found: false };
      throw error;
    }
    let tx;
    try {
      tx = Tx.decode(fromHex(data.tx));
    } catch (error) {
      if (error instanceof EncodingError || error instanceof ValidationError) throw new ChainError('the node sent a malformed transaction');
      throw error;
    }
    const sameTx = toHex(tx.txId) === txIdHex;
    const checks = [check('the node sent the transaction that was asked for', sameTx, sameTx ? '' : 'its bytes have another id')];
    if (!isInt(data.height, 1, Number.MAX_SAFE_INTEGER) || !isInt(data.index, 0, 2 ** 32)) throw new ChainError('malformed transaction position');
    const { header, txCount, checks: headerChecks } = await this.header(data.height);
    const { size, path } = decodeTxProof(data.proof, txCount);
    const included = verifyMerkleProof(header.txRoot, tx.encode(), data.index, size, path);
    checks.push(
      check(
        `the transaction is in block ${data.height}`,
        included,
        included ? `inclusion proof checked against the block's transaction root (position ${data.index} of ${size})` : 'the inclusion proof does not lead to the transaction root',
      ),
      ...headerChecks,
    );
    return { found: true, height: data.height, index: data.index, timeMs: header.timeMs, tx, checks };
  }

  /**
   * The election `idHex`: `{config, status, electionKey, ringSizes,
   * ballotCount, result, chainTimeMs, checks}`.  The definition is verified by
   * recomputing its id.  The election key is verified by a state proof when
   * the node gives one; `chainTimeMs` is then the time of the block it was
   * proved under (a block the genesis validators signed), else `null`.
   * `status`, `ballotCount` and `result` are as the node says.
   */
  async election(idHex) {
    requireId(idHex, 'an election id');
    const { data, height: viewHeight } = await this.view(PATHS.election(idHex));
    if (data.election_id !== undefined && data.election_id !== idHex) throw new ChainError('the node answered for another election');
    let config;
    try {
      config = ElectionConfig.fromObj(data.config);
    } catch (error) {
      if (error instanceof ValidationError) throw new ChainError(`the node sent a malformed election definition: ${error.message}`);
      throw error;
    }
    const sameId = toHex(config.electionId) === idHex;
    const checks = [
      check(
        'the election definition (candidates, rule, trustees) is the one with this id',
        sameId,
        sameId ? 'its id was recomputed here' : 'the definition the node sent has another id',
      ),
    ];
    if (this.genesis !== null) {
      const sameChain = config.chainId === this.genesis.chainId;
      checks.push(check('the election belongs to the chain of the genesis file', sameChain, sameChain ? '' : `it names chain ${config.chainId}`));
    }
    let electionKey = null;
    let chainTimeMs = null;
    if (data.election_key !== null && data.election_key !== undefined) {
      electionKey = pointField(data.election_key, 'the node sent a malformed election key');
      const proved = await this.state(STATE_KEYS.electionKey(idHex));
      const what = 'the election key (your ballot is sealed to it) is the one on the chain';
      if (proved.value === null) {
        checks.push(check(what, null, proved.checks[0].detail));
      } else {
        const same = isPlainObject(proved.value) && proved.value.election_key === data.election_key;
        const ok = same ? combine(proved.checks) : false;
        checks.push(check(what, ok, same ? describe(proved.checks) : 'the proved state entry holds another key'));
        // The chain's own clock: the time of the block the key was proved under,
        // which the validators signed.  Only a verified block's time is kept.
        if (ok === true) chainTimeMs = (await this.header(proved.height)).header.timeMs;
      }
    }
    const result = isPlainObject(data.result) ? data.result : null;
    if (result !== null) checks.push(await this.#resultCheck(idHex, result));
    const ringSizes = data.ring_sizes ?? [];
    if (!Array.isArray(ringSizes) || !ringSizes.every((size) => isInt(size, 2, 1024))) throw new ChainError('the node sent malformed ring sizes');
    return {
      idHex,
      config,
      status: typeof data.status === 'string' ? data.status.slice(0, 32) : null,
      electionKey,
      ringSizes: Array.from(ringSizes),
      ballotCount: isInt(data.ballot_count, 0, Number.MAX_SAFE_INTEGER) ? data.ballot_count : null,
      rollCount: isInt(data.roll_count, 0, Number.MAX_SAFE_INTEGER) ? data.roll_count : null,
      rollSealed: data.roll_sealed === true,
      failure: isPlainObject(data.failure) ? data.failure : null,
      viewHeight,
      chainTimeMs,
      result,
      checks,
    };
  }

  /**
   * One election route's answer, unwrapped: `{height, data}`.  Every election
   * route answers `{"height": h, "data": view}`; anything else is refused
   * with ChainError.  Nothing in a view is verified by this call.
   */
  async view(path) {
    const answer = await this.request(path);
    if (!hasExactKeys(answer, VIEW_KEYS)) throw new ChainError('the node did not answer with {height, data}');
    if (!isInt(answer.height, 0, Number.MAX_SAFE_INTEGER)) throw new ChainError('the node sent a malformed height');
    if (!isPlainObject(answer.data) && !Array.isArray(answer.data)) throw new ChainError('the node sent no data');
    return { height: answer.height, data: answer.data };
  }

  /** `GET /v1/elections`: the node's list of elections, `{height, elections}`.  Not verified. */
  async elections() {
    const { height, data } = await this.view(PATHS.elections());
    if (!Array.isArray(data) || !data.every(isPlainObject)) throw new ChainError('the node sent a malformed list of elections');
    return { height, elections: data };
  }

  /**
   * One of the other views of an election, as the node says it:
   * `{height, data, checks}` with one unverified check.  `kind` is
   * `ceremony`, `roll`, `ballots`, `decryption` or `positions`; the last
   * three take `first` and `limit`.
   */
  async electionView(kind, idHex, first = 0, limit = 100) {
    requireId(idHex, 'an election id');
    let path;
    if (kind === 'ceremony' || kind === 'roll') {
      path = PATHS[kind](idHex);
    } else if (kind === 'ballots' || kind === 'decryption' || kind === 'positions') {
      requirePage(first, limit);
      path = PATHS[kind](idHex, first, limit);
    } else {
      throw new ApiError('no such view of an election');
    }
    const { height, data } = await this.view(path);
    if (!isPlainObject(data)) throw new ChainError('the node sent a malformed view');
    if (data.election_id !== undefined && data.election_id !== idHex) throw new ChainError('the node answered for another election');
    return { height, data, checks: [check(`the ${kind} view of the election`, null, "these are the node's own words")] };
  }

  /**
   * `GET /v1/elections/<id>/result`: `{status, result, failure, height,
   * checks}`.  The result is compared with the proved state entry
   * `election/<id>/result`; `status` and `failure` are the node's words.
   */
  async result(idHex) {
    requireId(idHex, 'an election id');
    const { height, data } = await this.view(PATHS.result(idHex));
    if (!isPlainObject(data)) throw new ChainError('the node sent a malformed result view');
    if (data.election_id !== undefined && data.election_id !== idHex) throw new ChainError('the node answered for another election');
    const result = isPlainObject(data.result) ? data.result : null;
    const checks = [];
    if (result !== null) checks.push(await this.#resultCheck(idHex, result));
    return {
      status: typeof data.status === 'string' ? data.status.slice(0, 32) : null,
      failure: isPlainObject(data.failure) ? data.failure : null,
      result,
      height,
      checks,
    };
  }

  /**
   * `GET /v1/elections/<id>/explanation`: the plain-language explanation of
   * the count (medivote/tally/report.py `Explanation.to_obj()`), as the node
   * says it: `{found: true, explanation, height, checks}` with one unverified
   * check, or `{found: false}` while the election has no result (the node's
   * 404) or when the node does not have this route.  Nothing in it is proved:
   * whoever shows it compares its numbers with the proved result first
   * (ui/result.mjs `explainedResult`).
   */
  async explanation(idHex) {
    requireId(idHex, 'an election id');
    let answer;
    try {
      answer = await this.view(PATHS.explanation(idHex));
    } catch (error) {
      if (error instanceof ApiError && (error.status === 404 || error.code === 'not_found')) return { found: false };
      throw error;
    }
    if (!isPlainObject(answer.data)) throw new ChainError('the node sent a malformed explanation');
    return {
      found: true,
      explanation: answer.data,
      height: answer.height,
      checks: [check('the explanation of the count', null, "these are the node's own words")],
    };
  }

  async #resultCheck(idHex, result) {
    const proved = await this.state(STATE_KEYS.result(idHex));
    const what = 'the result is the one recorded on the chain';
    if (proved.value === null) return check(what, null, proved.checks[0].detail);
    let same = false;
    try {
      same = bytesEqual(canonicalBytes(proved.value), canonicalBytes(result));
    } catch (error) {
      if (!(error instanceof EncodingError)) throw error;
    }
    return check(what, same ? combine(proved.checks) : false, same ? describe(proved.checks) : 'the proved state entry holds another result');
  }

  /**
   * Ring `index` of the election: `{keys: [Point], checks}`.  Verified by a
   * state proof when the node gives one.
   */
  async ring(idHex, index, expectedSize = null) {
    requireId(idHex, 'an election id');
    if (!isInt(index, 0, 2 ** 40 - 1)) throw new ApiError('a ring index is a non-negative integer');
    const { data } = await this.view(PATHS.ring(idHex, index));
    const members = data.members; // queries.ring_json: {election_id, index, members}
    if (!Array.isArray(members) || members.length < 2 || members.length > 1024) throw new ChainError('the node sent a malformed ring');
    if ((data.index !== undefined && data.index !== index) || (data.election_id !== undefined && data.election_id !== idHex)) {
      throw new ChainError('the node answered with another ring');
    }
    if (expectedSize !== null && members.length !== expectedSize) throw new ChainError('the ring has another size than the node announced');
    const keys = members.map((hex) => pointField(hex, 'the node sent a malformed ring key'));
    const proved = await this.state(STATE_KEYS.ring(idHex, index));
    const what = `ring ${index} (the voters your ballot hides among) is the one on the chain`;
    if (proved.value === null) return { keys, checks: [check(what, null, proved.checks[0].detail)] };
    const same =
      Array.isArray(proved.value) && proved.value.length === members.length && proved.value.every((hex, i) => hex === members[i]);
    return { keys, checks: [check(what, same ? combine(proved.checks) : false, same ? describe(proved.checks) : 'the proved state entry holds other keys')] };
  }

  /** Every ring of the election, in order: `{rings: [[Point]], checks}` (the checks merged into one per kind). */
  async rings(idHex, ringSizes) {
    const rings = [];
    const all = [];
    for (let index = 0; index < ringSizes.length; index++) {
      const { keys, checks } = await this.ring(idHex, index, ringSizes[index]);
      rings.push(keys);
      all.push(...checks);
    }
    const what = `all ${ringSizes.length} rings (the voters your ballot hides among) are the ones on the chain`;
    const failed = all.find((item) => item.ok === false);
    const unverified = all.find((item) => item.ok === null);
    const first = failed ?? unverified ?? all[0];
    return { rings, checks: all.length ? [check(what, combine(all), first.detail)] : [] };
  }

  /**
   * Is the key image `imageHex` recorded as used in the election?  Only a
   * state proof can say yes: `{recorded: true, ballotIndex, height, checks}`,
   * or `{recorded: null, checks}` when the node gives no proof (a state proof
   * cannot show that an entry is absent).
   */
  async keyImage(idHex, imageHex) {
    requireId(idHex, 'an election id');
    if (typeof imageHex !== 'string' || !HEX66.test(imageHex)) throw new ApiError('a key image is 66 lower-case hex characters');
    const proved = await this.state(STATE_KEYS.image(idHex, imageHex));
    if (proved.value === null) return { recorded: null, ballotIndex: null, height: null, checks: proved.checks };
    const ok = combine(proved.checks);
    return {
      recorded: ok === false ? null : true,
      ballotIndex: isInt(proved.value, 0, Number.MAX_SAFE_INTEGER) ? proved.value : null,
      height: proved.height,
      checks: [check('your key image is recorded in the election state', ok, describe(proved.checks))],
    };
  }
}

/** false if any check failed, else null if any could not be verified, else true. */
export function combine(checks) {
  if (checks.some((item) => item.ok === false)) return false;
  if (checks.some((item) => item.ok === null)) return null;
  return true;
}

function describe(checks) {
  const worst = checks.find((item) => item.ok === false) ?? checks.find((item) => item.ok === null);
  if (worst) return `${worst.what}: ${checkWord(worst.ok)}${worst.detail ? ` (${worst.detail})` : ''}`;
  return checks.map((item) => item.detail).filter(Boolean).join('; ');
}
