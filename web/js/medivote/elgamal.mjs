// Exponential ElGamal over secp256k1: additively homomorphic encryption.
//
// A port of medivote/crypto/elgamal.py (and, for `decrypt`, of the small
// discrete logarithm search in medivote/crypto/dlog.py).
//
// A ciphertext of the message `m` under the public key `K = x * G` with
// randomness `r` is the pair
//
//     a = r * G        b = m * G + r * K
//
// Adding two ciphertexts component-wise gives a ciphertext of the sum of the
// messages under the sum of the randomness.
//
// Security notes
// --------------
// * Exponential ElGamal is malleable by design.  A ciphertext on its own
//   proves nothing about its content: ballots must carry the proofs from
//   bitproof.mjs, bound to their context.
// * Messages and randomness are BigInt values, reduced modulo the group
//   order.  Randomness that is zero modulo the order is refused, because `a`
//   would be the point at infinity and `b` would show the message in the
//   clear.
// * A homomorphic result may have the point at infinity as a component.  Such
//   a value is fine to compute with but has no wire encoding: `toObj` throws.
// * Encryption randomness comes straight from `randomScalar` and is NOT
//   hedged, here or in the Python reference: there is no secret to hedge it
//   with, and deriving it from the message would make equal votes look
//   equal.  A generator that repeats therefore repeats `r`, and two
//   ciphertexts with the same `r` under one key show the difference of their
//   messages (`b1 - b2 = (m1 - m2) * G`).  A generator that returns only
//   zeros is refused; one that is stuck on another value is not detected.
//   Ballot secrecy depends on the platform generator working.
// * The arithmetic is not constant time (see group.mjs), and `decrypt` takes
//   a time that depends on the message: only use it on values that are about
//   to be published anyway.

import { hasExactKeys } from './codec.mjs';
import { CryptoError } from './errors.mjs';
import { G, N, Point, modN, multiMul, randomScalar } from './group.mjs';

function checkKey(key) {
  if (!Point.isPoint(key) || key.isInfinity) {
    throw new CryptoError('an encryption key must be a point other than infinity');
  }
}

/** Fresh randomness, or the caller's reduced modulo N; never zero. */
function pickRandomness(randomness) {
  if (randomness === null || randomness === undefined) return randomScalar();
  if (typeof randomness !== 'bigint') throw new CryptoError('randomness must be a BigInt');
  const r = modN(randomness);
  if (r === 0n) throw new CryptoError('randomness must not be zero modulo the group order');
  return r;
}

/** An exponential ElGamal ciphertext `(a, b) = (r*G, m*G + r*K)`.  Immutable. */
export class Ciphertext {
  // Present only on objects this constructor made; see `isCiphertext`.
  #made = true;

  /**
   * True only for an object made by this constructor, whose `a` and `b` are
   * therefore real points held in frozen data properties.  `instanceof` would
   * also accept `Object.create(Ciphertext.prototype)`, with no components or
   * with look-alikes that merely answer `isInfinity`.
   */
  static isCiphertext(value) {
    return typeof value === 'object' && value !== null && #made in value;
  }

  constructor(a, b) {
    if (!Point.isPoint(a) || !Point.isPoint(b)) {
      throw new CryptoError('ciphertext components must be points');
    }
    this.a = a;
    this.b = b;
    Object.freeze(this);
  }

  /** `{"a": hex66, "b": hex66}`.  Throws if a component is infinity. */
  toObj() {
    return { a: this.a.toHex(), b: this.b.toHex() };
  }

  /** Strict decoding; a decoded ciphertext never has an infinite component. */
  static fromObj(obj) {
    if (!hasExactKeys(obj, ['a', 'b'])) throw new CryptoError('malformed ciphertext');
    return new Ciphertext(Point.fromHex(obj.a), Point.fromHex(obj.b));
  }

  add(other) {
    if (!Ciphertext.isCiphertext(other)) throw new TypeError('can only add a Ciphertext');
    return new Ciphertext(this.a.add(other.a), this.b.add(other.b));
  }

  sub(other) {
    if (!Ciphertext.isCiphertext(other)) throw new TypeError('can only subtract a Ciphertext');
    return new Ciphertext(this.a.sub(other.a), this.b.sub(other.b));
  }

  neg() {
    return new Ciphertext(this.a.neg(), this.b.neg());
  }

  /** Multiply the message (and the randomness) by `k` modulo N. */
  scale(k) {
    if (typeof k !== 'bigint') throw new CryptoError('a ciphertext is scaled by a BigInt');
    return new Ciphertext(this.a.mul(k), this.b.mul(k));
  }

  equals(other) {
    return Ciphertext.isCiphertext(other) && this.a.equals(other.a) && this.b.equals(other.b);
  }
}

/**
 * Encrypt `message` (a BigInt, reduced modulo N) under `key`.
 *
 * Returns `[ciphertext, randomness]` with the randomness reduced to
 * [1, N-1]; the caller needs it to prove statements about the ciphertext and
 * must keep it secret.
 */
export function encrypt(key, message, randomness = null) {
  checkKey(key);
  if (typeof message !== 'bigint') throw new CryptoError('message must be a BigInt');
  const r = pickRandomness(randomness);
  return [new Ciphertext(G.mul(r), multiMul([[modN(message), G], [r, key]])), r];
}

/**
 * Add a fresh encryption of zero: same message, unlinkable ciphertext.
 *
 * Returns `[ciphertext, added]` where `added` is the randomness that was
 * added, so the new total is the old randomness plus `added`.
 */
export function rerandomize(key, ct, randomness = null) {
  checkKey(key);
  if (!Ciphertext.isCiphertext(ct)) throw new CryptoError('not a ciphertext');
  const r = pickRandomness(randomness);
  return [new Ciphertext(ct.a.add(G.mul(r)), ct.b.add(key.mul(r))), r];
}

/** Return `m * G = b - secret * a` (the point at infinity when `m == 0`). */
export function decryptPoint(secret, ct) {
  if (typeof secret !== 'bigint' || modN(secret) === 0n) {
    throw new CryptoError('a decryption key must be a non-zero BigInt modulo N');
  }
  if (!Ciphertext.isCiphertext(ct)) throw new CryptoError('not a ciphertext');
  return ct.b.sub(ct.a.mul(secret));
}

/**
 * Decrypt a message known to lie in [0, maxMessage] (both BigInt).
 *
 * Throws CryptoError when it does not, which is also what a wrong key or a
 * ciphertext of a negative total looks like.
 */
export function decrypt(secret, ct, maxMessage) {
  return solveDlog(decryptPoint(secret, ct), maxMessage);
}

/** Homomorphic sum of one or more ciphertexts (any iterable); throws on empty input. */
export function sumCiphertexts(cts) {
  if (cts === null || cts === undefined || typeof cts[Symbol.iterator] !== 'function') {
    throw new CryptoError('cannot sum something that is not iterable');
  }
  let total = null;
  for (const ct of cts) {
    if (!Ciphertext.isCiphertext(ct)) throw new CryptoError('not a ciphertext');
    total = total === null ? ct : total.add(ct);
  }
  if (total === null) throw new CryptoError('cannot sum zero ciphertexts');
  return total;
}

// -- small discrete logarithms (baby-step giant-step, as in dlog.py) ---------------

/** Largest `maxValue` `solveDlog` accepts. */
export const MAX_DLOG_VALUE = 2n ** 32n;

const MIN_TABLE_SIZE = 2 ** 6;
const MAX_TABLE_SIZE = 2 ** 16;

// Table size -> Map from the x coordinate of j*G to (j << 1) | (y of j*G is odd).
const tables = new Map();

/** Smallest allowed power of two `T` with `T * T > maxValue` (clamped). */
function tableSize(maxValue) {
  let size = MIN_TABLE_SIZE;
  while (size < MAX_TABLE_SIZE && BigInt(size) * BigInt(size) <= maxValue) size *= 2;
  return size;
}

function babyTable(size) {
  let table = tables.get(size);
  if (table === undefined) {
    table = new Map();
    let point = G;
    for (let j = 1; j <= size; j++) {
      table.set(point.x, j * 2 + Number(point.y & 1n));
      point = point.add(G);
    }
    tables.set(size, table);
  }
  return table;
}

/**
 * Return the `m` in [0, maxValue] with `m * G == point`, as a BigInt.
 *
 * Throws CryptoError when there is none (for example after decrypting with
 * the wrong key) or when the arguments are invalid.  The point at infinity is
 * `0 * G`.  Not constant time: how long it takes depends on `m`.  The first
 * call for a large `maxValue` builds a table of up to 65536 points, which
 * takes a few seconds.
 */
export function solveDlog(point, maxValue) {
  if (!Point.isPoint(point)) throw new CryptoError('solveDlog needs a group element');
  if (typeof maxValue !== 'bigint') throw new CryptoError('maxValue must be a BigInt');
  if (maxValue < 0n || maxValue > MAX_DLOG_VALUE) throw new CryptoError('maxValue out of range');
  if (point.isInfinity) return 0n;

  const size = tableSize(maxValue);
  const table = babyTable(size);
  const width = BigInt(2 * size + 1);
  const giantStep = G.mul(width).neg();

  // Block `i` has centre `c = size + i * width` and covers `c - size ..
  // c + size`; the blocks tile 0, 1, 2, ... without gaps or overlaps.
  // Invariant: `current == point - centre * G`.
  let centre = BigInt(size);
  let current = point.sub(G.mul(centre));
  while (centre - BigInt(size) <= maxValue) {
    let candidate = null;
    if (current.isInfinity) {
      candidate = centre;
    } else {
      const entry = table.get(current.x);
      if (entry !== undefined) {
        const j = BigInt(entry >> 1);
        const sameSign = Number(current.y & 1n) === (entry & 1);
        candidate = sameSign ? centre + j : centre - j;
      }
    }
    if (candidate !== null) {
      // The solution is unique, so a candidate that is out of range or does
      // not check out ends the search.
      if (candidate <= maxValue && G.mul(candidate).equals(point)) return candidate;
      break;
    }
    current = current.add(giantStep);
    centre += width;
  }
  throw new CryptoError('no discrete logarithm in the allowed range');
}
