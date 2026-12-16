// Basic sigma protocols made non-interactive with Fiat-Shamir.
//
// A port of medivote/crypto/sigma.py.
//
// * `schnorrProve` / `schnorrVerify`: knowledge of `x` with `Y = x * B`.
// * `dleqProve` / `dleqVerify` (Chaum-Pedersen): the same `x` satisfies
//   `Y1 = x * B1` and `Y2 = x * B2`.
//
// Conventions every other proof in MediVote follows
// -------------------------------------------------
// * The challenge hashes the full statement (all bases and public values),
//   the prover's commitments and a caller-supplied `context`.
// * Proofs are stored as `(challenge, response)`; the verifier recomputes the
//   commitments and compares challenges.
// * Nonces are hedged: derived from the secret, the statement and 32 fresh
//   random bytes, so a weak random number generator alone cannot leak the
//   key, and a repeated statement never repeats a nonce while the generator
//   works.
// * `*Verify` returns `false` for a bad proof and does not throw, whatever it
//   is handed.  `context` is a Uint8Array: the provers throw CryptoError for
//   anything else and the verifiers answer `false`, as the Python reference
//   does.
// * A proof is recognised by `SigmaProof.isSigmaProof`, which only an object
//   made by the constructor passes.  `instanceof` would also accept
//   `Object.create(SigmaProof.prototype)` with whatever getters its maker
//   liked.

import { hasExactKeys } from './codec.mjs';
import { CryptoError } from './errors.mjs';
import { isBytes } from './hash.mjs';
import {
  G,
  N,
  Point,
  hashToScalar,
  modN,
  multiMul,
  randomBytes,
  scalarFromHex,
  scalarToBytes,
  scalarToHex,
} from './group.mjs';

/** Fiat-Shamir challenge scalar for the proof system named by `tag`. */
export function challenge(tag, ...parts) {
  // Checked before the `+`, which would turn any value into text (or throw a
  // TypeError for a Symbol or an object without toString).
  if (typeof tag !== 'string') throw new CryptoError('hash tag must be a string');
  return hashToScalar('medivote/challenge/' + tag, ...parts);
}

/** Hedged nonce: hash of the secret, the statement and 32 fresh random bytes. */
export function deriveNonce(secret, tag, ...parts) {
  if (typeof secret !== 'bigint') throw new CryptoError('a nonce is derived from a BigInt secret');
  if (typeof tag !== 'string') throw new CryptoError('hash tag must be a string');
  const secretBytes = scalarToBytes(modN(secret));
  for (;;) {
    const k = hashToScalar('medivote/nonce/' + tag, secretBytes, randomBytes(32), ...parts);
    if (k !== 0n) return k;
  }
}

/** A `(challenge, response)` pair; used for both Schnorr and DLEQ proofs. */
export class SigmaProof {
  // Present only on objects this constructor made; see `isSigmaProof`.
  #made = true;

  constructor(c, s) {
    this.c = c;
    this.s = s;
    Object.freeze(this);
  }

  /**
   * True only for an object made by this constructor.  Such an object is
   * frozen with `c` and `s` as plain data properties, so what a verifier
   * checks is what it then computes with.
   */
  static isSigmaProof(value) {
    return typeof value === 'object' && value !== null && #made in value;
  }

  /** `{"c": hex64, "s": hex64}`; throws CryptoError for scalars with no encoding. */
  toDict() {
    return { c: scalarToHex(this.c), s: scalarToHex(this.s) };
  }

  static fromDict(data) {
    if (!hasExactKeys(data, ['c', 's'])) throw new CryptoError('malformed proof');
    return new SigmaProof(scalarFromHex(data.c, true), scalarFromHex(data.s, true));
  }

  equals(other) {
    return SigmaProof.isSigmaProof(other) && this.c === other.c && this.s === other.s;
  }
}

function usable(...points) {
  return points.every((p) => Point.isPoint(p) && !p.isInfinity);
}

function inRange(proof) {
  return (
    SigmaProof.isSigmaProof(proof) &&
    typeof proof.c === 'bigint' &&
    typeof proof.s === 'bigint' &&
    proof.c >= 0n &&
    proof.c < N &&
    proof.s >= 0n &&
    proof.s < N
  );
}

// -- Schnorr proof of knowledge --------------------------------------------------

const SCHNORR = 'schnorr';

/** Prove knowledge of `x` such that `Y = x * base`. */
export function schnorrProve(x, context, base = G) {
  if (typeof x !== 'bigint' || !usable(base)) throw new CryptoError('invalid witness or base');
  x = modN(x);
  if (x === 0n) throw new CryptoError('invalid witness or base');
  if (!isBytes(context)) throw new CryptoError('context must be bytes');
  // One private copy for both hashes below.  The nonce and the challenge must
  // see the same statement: a context that changed between the two (a view
  // of shared memory) would pair one nonce with a challenge it was not made
  // for.
  context = Uint8Array.from(context);
  const y = base.mul(x);
  const k = deriveNonce(x, SCHNORR, base.toBytes(), y.toBytes(), context);
  const r = base.mul(k);
  const c = challenge(SCHNORR, base.toBytes(), y.toBytes(), r.toBytes(), context);
  return new SigmaProof(c, modN(k + c * x));
}

export function schnorrVerify(y, proof, context, base = G) {
  if (!usable(y, base) || !inRange(proof) || !isBytes(context)) return false;
  const r = multiMul([[proof.s, base], [N - proof.c, y]]);
  if (r.isInfinity) return false;
  return proof.c === challenge(SCHNORR, base.toBytes(), y.toBytes(), r.toBytes(), context);
}

// -- Chaum-Pedersen equality of discrete logs -------------------------------------

const DLEQ = 'dleq';

/** Prove `log_b1(x*b1) == log_b2(x*b2)` without revealing `x`. */
export function dleqProve(x, b1, b2, context) {
  if (typeof x !== 'bigint' || !usable(b1, b2)) throw new CryptoError('invalid witness or bases');
  x = modN(x);
  if (x === 0n) throw new CryptoError('invalid witness or bases');
  if (!isBytes(context)) throw new CryptoError('context must be bytes');
  // One private copy for both hashes below.  The nonce and the challenge must
  // see the same statement: a context that changed between the two (a view
  // of shared memory) would pair one nonce with a challenge it was not made
  // for.
  context = Uint8Array.from(context);
  const y1 = b1.mul(x);
  const y2 = b2.mul(x);
  const statement = [b1.toBytes(), y1.toBytes(), b2.toBytes(), y2.toBytes()];
  const k = deriveNonce(x, DLEQ, ...statement, context);
  const r1 = b1.mul(k);
  const r2 = b2.mul(k);
  const c = challenge(DLEQ, ...statement, r1.toBytes(), r2.toBytes(), context);
  return new SigmaProof(c, modN(k + c * x));
}

export function dleqVerify(b1, y1, b2, y2, proof, context) {
  if (!usable(b1, y1, b2, y2) || !inRange(proof) || !isBytes(context)) return false;
  const r1 = multiMul([[proof.s, b1], [N - proof.c, y1]]);
  const r2 = multiMul([[proof.s, b2], [N - proof.c, y2]]);
  if (r1.isInfinity || r2.isInfinity) return false;
  const statement = [b1.toBytes(), y1.toBytes(), b2.toBytes(), y2.toBytes()];
  return proof.c === challenge(DLEQ, ...statement, r1.toBytes(), r2.toBytes(), context);
}
