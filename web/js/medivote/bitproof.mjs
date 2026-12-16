// Set-membership proofs: "this ciphertext encrypts one of these values".
//
// A port of medivote/crypto/bitproof.py; tags, transcript and wire format are
// identical.
//
// For an exponential ElGamal ciphertext `(a, b)` under the key `K`, the
// statement is: for some `v` in a public list of allowed values there is an
// `r` with
//
//     a = r * G        b - v * G = r * K
//
// that is, a Chaum-Pedersen equality of discrete logarithms `DLEQ(G, a; K,
// b - v*G)` holds for at least one allowed `v`.  The proof is the standard
// disjunction of sigma protocols (Cramer, Damgard, Schoenmakers): the prover
// answers the true branch honestly and simulates the others.
//
// Wire form and checks
// --------------------
// * A proof is one `(challenge, response)` pair per allowed value, in the
//   order of the allowed list.  The verifier recomputes `s_i*G - c_i*a` and
//   `s_i*K - c_i*(b - v_i*G)` for every branch and accepts when the branch
//   challenges sum to the hash.
// * The hash covers `G`, `K`, `a`, `b`, the allowed list (reduced modulo N,
//   in order), every recomputed commitment and the caller's context.
// * The number of pairs must equal the number of allowed values.  Without
//   that check a spare challenge, tied to no commitment, could absorb any
//   difference and every proof would verify.
// * Keys and ciphertext components at infinity are refused, as is a proof
//   whose recomputed commitment is the point at infinity.
// * All prover randomness, including the simulated challenges and responses,
//   is hedged through `deriveNonce`.
//
// Allowed values, the value and the randomness are BigInt; `context` is a
// Uint8Array; `allowed` is an Array.

import { hasExactKeys } from './codec.mjs';
import { CryptoError } from './errors.mjs';
import { Ciphertext } from './elgamal.mjs';
import { G, N, Point, modN, multiMul, scalarFromHex, scalarToBytes, scalarToHex } from './group.mjs';
import { concatBytes, isBytes } from './hash.mjs';
import { challenge, deriveNonce } from './sigma.mjs';

/** Largest number of allowed values in one statement. */
export const MAX_SET_SIZE = 16;

const TAG = 'bitproof/set-membership';
const TAG_NONCE = TAG + '/nonce';
const TAG_SIM_CHALLENGE = TAG + '/sim-challenge';
const TAG_SIM_RESPONSE = TAG + '/sim-response';

const BIT = Object.freeze([0n, 1n]);

/** One `(challenge, response)` pair per allowed value, in list order.  Immutable. */
export class SetMembershipProof {
  // Present only on objects this constructor made; see `isSetMembershipProof`.
  #made = true;

  /** True only for an object made by this constructor (not for one that merely inherits from it). */
  static isSetMembershipProof(value) {
    return typeof value === 'object' && value !== null && #made in value;
  }

  constructor(challenges, responses) {
    this.challenges = Array.isArray(challenges) ? Object.freeze(Array.from(challenges)) : challenges;
    this.responses = Array.isArray(responses) ? Object.freeze(Array.from(responses)) : responses;
    Object.freeze(this);
  }

  /**
   * `{"c": [hex64, ...], "s": [hex64, ...]}`.
   *
   * Throws CryptoError for a proof `fromObj` would not read back: no branches
   * or more than MAX_SET_SIZE, a different number of challenges and
   * responses, or a scalar out of range (as `to_obj` does in Python).
   */
  toObj() {
    const size = Array.isArray(this.challenges) ? this.challenges.length : 0;
    if (size < 1 || size > MAX_SET_SIZE || !wellFormed(this, size)) {
      throw new CryptoError('set-membership proof cannot be encoded');
    }
    return { c: this.challenges.map(scalarToHex), s: this.responses.map(scalarToHex) };
  }

  /** Strict decoding; `expectedSize` pins the number of branches. */
  static fromObj(obj, expectedSize = null) {
    const sized = expectedSize !== null && expectedSize !== undefined;
    if (sized && (!Number.isSafeInteger(expectedSize) || expectedSize < 1 || expectedSize > MAX_SET_SIZE)) {
      throw new CryptoError('invalid expected proof size');
    }
    if (!hasExactKeys(obj, ['c', 's'])) throw new CryptoError('malformed set-membership proof');
    const cs = obj.c;
    const ss = obj.s;
    if (!Array.isArray(cs) || !Array.isArray(ss)) {
      throw new CryptoError('malformed set-membership proof');
    }
    if (cs.length < 1 || cs.length > MAX_SET_SIZE || ss.length !== cs.length) {
      throw new CryptoError('set-membership proof has the wrong number of branches');
    }
    if (sized && cs.length !== expectedSize) {
      throw new CryptoError('set-membership proof has the wrong number of branches');
    }
    return new SetMembershipProof(
      Array.from(cs, (c) => scalarFromHex(c, true)),
      Array.from(ss, (s) => scalarFromHex(s, true)),
    );
  }

  equals(other) {
    const same = (x, y) =>
      Array.isArray(x) && Array.isArray(y) && x.length === y.length && x.every((v, i) => v === y[i]);
    return (
      SetMembershipProof.isSetMembershipProof(other) &&
      same(this.challenges, other.challenges) &&
      same(this.responses, other.responses)
    );
  }
}

// -- shared by prover and verifier ---------------------------------------------

/**
 * The allowed list reduced modulo N, or `null` if it is not acceptable.
 *
 * Acceptable is an Array of 1 to MAX_SET_SIZE BigInt values that are distinct
 * modulo N.  Anything else (typed arrays, strings, Sets, iterators, Numbers)
 * is refused on purpose.
 */
function allowedValues(allowed) {
  if (!Array.isArray(allowed)) return null;
  if (allowed.length < 1 || allowed.length > MAX_SET_SIZE) return null;
  const values = [];
  for (let i = 0; i < allowed.length; i++) {
    if (typeof allowed[i] !== 'bigint') return null;
    values.push(modN(allowed[i]));
  }
  if (new Set(values).size !== values.length) return null;
  return values;
}

function usable(key, ct, context) {
  return (
    Point.isPoint(key) &&
    !key.isInfinity &&
    Ciphertext.isCiphertext(ct) &&
    !ct.a.isInfinity &&
    !ct.b.isInfinity &&
    isBytes(context)
  );
}

/** Everything public the proof is about; the first parts of every hash. */
function statementOf(key, ct, values) {
  return [
    G.toBytes(),
    key.toBytes(),
    ct.a.toBytes(),
    ct.b.toBytes(),
    concatBytes(...values.map(scalarToBytes)),
  ];
}

/** `[s*G - c*a, s*K - c*(b - value*G)]`: what a branch must have committed to. */
function branchCommitments(key, ct, value, c, s) {
  const shifted = ct.b.sub(G.mul(value));
  return [multiMul([[s, G], [N - c, ct.a]]), multiMul([[s, key], [N - c, shifted]])];
}

function wellFormed(proof, size) {
  if (!SetMembershipProof.isSetMembershipProof(proof)) return false;
  for (const scalars of [proof.challenges, proof.responses]) {
    if (!Array.isArray(scalars) || scalars.length !== size) return false;
    if (!scalars.every((x) => typeof x === 'bigint' && x >= 0n && x < N)) return false;
  }
  return true;
}

/** The group arithmetic of verification, for inputs already known to be well formed. */
function check(key, ct, values, proof, context) {
  const commitments = [];
  let sum = 0n;
  for (let i = 0; i < values.length; i++) {
    const [t1, t2] = branchCommitments(key, ct, values[i], proof.challenges[i], proof.responses[i]);
    if (t1.isInfinity || t2.isInfinity) return false;
    commitments.push(t1.toBytes(), t2.toBytes());
    sum += proof.challenges[i];
  }
  const expected = challenge(TAG, ...statementOf(key, ct, values), concatBytes(...commitments), context);
  return modN(sum) === expected;
}

// -- public API --------------------------------------------------------------------

/**
 * Prove that `ct` encrypts a member of `allowed` under `key`.
 *
 * `value` and `randomness` are the witness: `ct` must be exactly the
 * encryption of `value` with `randomness` (both taken modulo N), and `value`
 * must be in `allowed`; otherwise CryptoError is thrown.  For a sum or
 * difference of ciphertexts pass the same sum or difference of their values
 * and of their randomness.
 *
 * `allowed` is an Array of 1 to 16 BigInt values, distinct modulo N.  The
 * proof is bound to their order and to `context`, which should name
 * everything the proof must not be replayed across.
 */
export function proveInSet(key, ct, value, randomness, allowed, context) {
  if (!usable(key, ct, context)) throw new CryptoError('invalid key, ciphertext or context');
  const values = allowedValues(allowed);
  if (values === null) {
    throw new CryptoError('allowed must be an array of 1 to 16 distinct BigInt values');
  }
  if (typeof value !== 'bigint' || typeof randomness !== 'bigint') {
    throw new CryptoError('value and randomness must be BigInt');
  }
  const m = modN(value);
  const r = modN(randomness);
  const real = values.indexOf(m);
  if (real < 0) throw new CryptoError('value is not in the allowed set');
  if (!ct.a.equals(G.mul(r)) || !ct.b.equals(multiMul([[m, G], [r, key]]))) {
    throw new CryptoError('ciphertext does not encrypt value with this randomness');
  }

  const statement = statementOf(key, ct, values);
  const ctx = Uint8Array.from(context);
  const challenges = new Array(values.length).fill(0n);
  const responses = new Array(values.length).fill(0n);
  const commitments = [];
  let nonce = 0n;
  let simulated = 0n;
  for (let i = 0; i < values.length; i++) {
    let t1;
    let t2;
    if (i === real) {
      nonce = deriveNonce(r, TAG_NONCE, ...statement, ctx);
      t1 = G.mul(nonce);
      t2 = key.mul(nonce);
    } else {
      const index = new Uint8Array(4);
      new DataView(index.buffer).setUint32(0, i);
      challenges[i] = deriveNonce(r, TAG_SIM_CHALLENGE, ...statement, index, ctx);
      responses[i] = deriveNonce(r, TAG_SIM_RESPONSE, ...statement, index, ctx);
      simulated += challenges[i];
      [t1, t2] = branchCommitments(key, ct, values[i], challenges[i], responses[i]);
    }
    // toBytes throws CryptoError for infinity; a simulated commitment is
    // infinity only with negligible probability and the caller can retry.
    commitments.push(t1.toBytes(), t2.toBytes());
  }
  const c = challenge(TAG, ...statement, concatBytes(...commitments), ctx);
  challenges[real] = modN(c - simulated);
  responses[real] = modN(nonce + challenges[real] * r);
  return new SetMembershipProof(challenges, responses);
}

/**
 * True iff `proof` shows that `ct` encrypts a member of `allowed`.
 *
 * Returns `false`, never throws, for anything invalid: a key or ciphertext
 * component at infinity, an unacceptable allowed list, a proof of the wrong
 * shape or with scalars out of range, or a proof that does not check out.
 */
export function verifyInSet(key, ct, allowed, proof, context) {
  if (!usable(key, ct, context)) return false;
  const values = allowedValues(allowed);
  if (values === null || !wellFormed(proof, values.length)) return false;
  return check(key, ct, values, proof, Uint8Array.from(context));
}

/** Prove that `ct` encrypts 0 or 1. */
export function proveBit(key, ct, bit, randomness, context) {
  return proveInSet(key, ct, bit, randomness, BIT, context);
}

/** True iff `proof` shows that `ct` encrypts 0 or 1. */
export function verifyBit(key, ct, proof, context) {
  return verifyInSet(key, ct, BIT, proof, context);
}

/**
 * True iff every `[key, ct, allowed, proof, context]` item verifies.
 *
 * An empty batch is accepted: callers must check separately that they hold
 * the proofs they expect.  Every item is checked for shape before any group
 * arithmetic is done, so a malformed item is rejected at once.
 */
export function verifyInSetBatch(items) {
  if (!Array.isArray(items)) return false;
  const prepared = [];
  for (const item of items) {
    if (!Array.isArray(item) || item.length !== 5) return false;
    const [key, ct, allowed, proof, context] = item;
    if (!usable(key, ct, context)) return false;
    const values = allowedValues(allowed);
    if (values === null || !wellFormed(proof, values.length)) return false;
    prepared.push([key, ct, values, proof, Uint8Array.from(context)]);
  }
  return prepared.every((args) => check(...args));
}
