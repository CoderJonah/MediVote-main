// The voter roll: who may vote, and which ring each of them signs in.
//
// A port of medivote/protocol/roll.py.
//
// Registration: a voter's roll entry is their secp256k1 public key with a
// Schnorr proof that they know its secret key, bound to the election
// (`provePossession`).
//
// Rings: the sealed roll is cut into rings of about `ringSize` keys and a
// voter is anonymous among the members of their ring.  `assignRings` decides
// the rings from the election id and the whole roll:
//
// * the keys are ordered by `taggedHash("medivote/roll/order", electionId,
//   roll digest, key)`, or, when the election fixes a 32-byte ring seed, by
//   `taggedHash("medivote/roll/order/seeded", electionId, roll digest, seed,
//   key)`.  Without a seed whoever fixes the last key of the roll can steer
//   who shares a ring with whom; with a seed nobody could predict when the
//   roll was sealed they cannot.  Everybody must use the same seed: another
//   seed gives other rings, and a ballot signed for a ring of one assignment
//   does not verify against a ring of the other;
// * consecutive runs of `ringSize` keys become rings; a final run shorter
//   than `minRingMembers` is merged into the ring before it;
// * inside a ring the members are sorted by their encoding.
//
// A roll must not hold a key and its negation: the holder of `x` can sign as
// `x` and as `N - x`, with two different key images, and would vote twice
// with one secret.  `P` and `-P` share their x coordinate (`rollKeyId`), and
// `assignRings` refuses a roll in which two keys share it.
//
// The result is a pure function of the election id, the set of keys, the
// ring size and the seed.  A page that is given the whole roll can recompute its rings;
// a page that is given only its own ring trusts the node for the ring's
// composition (a wrong ring makes the ballot invalid, it does not reveal the
// vote, but a ring padded with the node's own keys would shrink the voter's
// anonymity set).

import { taggedHash, toHex } from './codec.mjs';
import {
  ELECTION_ID_BYTES,
  MAX_RING_SIZE,
  MIN_RING_SIZE,
  ValidationError,
  checkElectionId,
} from './election.mjs';
import { CryptoError } from './errors.mjs';
import { N, Point } from './group.mjs';
import { isBytes } from './hash.mjs';
import { RingSignature } from './ring.mjs';
import { SigmaProof, schnorrProve, schnorrVerify } from './sigma.mjs';
import { hasExactKeys, isPlainObject } from './codec.mjs';

export const MIN_ROLL_KEYS = 2;
/** Largest ring index a ballot may name. */
export const MAX_RING_INDEX = 2 ** 40 - 1;

const TAG_POSSESSION = 'medivote/roll/possession';
const TAG_DIGEST = 'medivote/roll/digest';
const TAG_ORDER = 'medivote/roll/order';
const TAG_ORDER_SEEDED = 'medivote/roll/order/seeded';
/** Length of the seed `assignRings` accepts. */
export const RING_SEED_BYTES = 32;

// -- small checks shared by the ballot modules ---------------------------------

/** True for a group element other than the point at infinity. */
export function isUsablePoint(value) {
  return Point.isPoint(value) && !value.isInfinity;
}

/** Return `secret` if it is a voter secret key (a BigInt in [1, N-1]); else throw CryptoError. */
export function checkSecret(secret) {
  if (typeof secret !== 'bigint' || secret <= 0n || secret >= N) {
    throw new CryptoError('secret key out of range');
  }
  return secret;
}

/** Return `ringSize` if it is a legal target ring size, else throw ValidationError. */
export function checkRingSize(ringSize) {
  if (!Number.isSafeInteger(ringSize) || ringSize < MIN_RING_SIZE || ringSize > MAX_RING_SIZE) {
    throw new ValidationError(`ring_size must be between ${MIN_RING_SIZE} and ${MAX_RING_SIZE}`);
  }
  return ringSize;
}

/** True for a safe integer in [0, MAX_RING_INDEX]. */
export function isRingIndex(value) {
  return Number.isSafeInteger(value) && value >= 0 && value <= MAX_RING_INDEX;
}

/** Smallest ring `assignRings` makes from a roll of at least `ringSize` keys. */
export function minRingMembers(ringSize) {
  return Math.max(2, Math.floor((checkRingSize(ringSize) + 1) / 2));
}

/** Largest ring `assignRings` can make: a full ring plus a merged remainder. */
export function maxRingMembers(ringSize) {
  return checkRingSize(ringSize) + minRingMembers(ringSize) - 1;
}

/**
 * `ring` as a new array if it could be a ring of an election with this ring
 * size: an Array of 2 to `maxRingMembers` distinct usable points.  Returns
 * `null` for anything else and never throws for a legal `ringSize`.
 */
export function ringMembers(ring, ringSize) {
  if (!Array.isArray(ring)) return null;
  if (ring.length < MIN_ROLL_KEYS || ring.length > maxRingMembers(ringSize)) return null;
  const members = Array.from(ring);
  if (!members.every(isUsablePoint)) return null;
  if (new Set(members.map((member) => member.toHex())).size !== members.length) return null;
  return members;
}

/**
 * Strictly decode a ballot's ring signature for an election with this ring
 * size.  The number of responses must be the size of a ring `assignRings`
 * could have made.  Throws ValidationError.
 */
export function decodeRingSignature(obj, ringSize) {
  const limit = maxRingMembers(ringSize);
  if (!isPlainObject(obj) || !Array.isArray(obj.s)) throw new ValidationError('malformed ring signature');
  if (obj.s.length < MIN_ROLL_KEYS || obj.s.length > limit) {
    throw new ValidationError('ring signature is for a ring size this election cannot have');
  }
  try {
    return RingSignature.fromObj(obj);
  } catch (error) {
    if (error instanceof CryptoError) throw new ValidationError(`malformed ring signature: ${error.message}`);
    throw error;
  }
}

// -- proof of possession ---------------------------------------------------------

function possessionContext(electionId) {
  return taggedHash(TAG_POSSESSION, electionId);
}

/**
 * Schnorr proof of knowledge of `secret` for `secret * G`, bound to the
 * election.  Throws CryptoError for a secret that is not a scalar in
 * [1, N-1] and ValidationError for a malformed election id.
 */
export function provePossession(secret, electionId) {
  const x = checkSecret(secret);
  return schnorrProve(x, possessionContext(checkElectionId(electionId)));
}

/**
 * True iff `proof` shows knowledge of the secret key of `publicKey` for this
 * election.  Returns `false`, never throws, for anything invalid.
 */
export function verifyPossession(publicKey, proof, electionId) {
  if (!isBytes(electionId) || electionId.length !== ELECTION_ID_BYTES) return false;
  if (!isUsablePoint(publicKey)) return false;
  return schnorrVerify(publicKey, proof, possessionContext(electionId));
}

/**
 * A voter's public key with its proof of possession.  Decoding does not
 * verify the proof (it does not know the election): call `verifyPossession`.
 */
export class RollEntry {
  constructor(publicKey, proof) {
    this.public = publicKey;
    this.proof = proof;
    Object.freeze(this);
  }

  /** `{"proof": {"c": hex64, "s": hex64}, "public": hex66}`. */
  toObj() {
    try {
      if (!isUsablePoint(this.public) || !SigmaProof.isSigmaProof(this.proof)) {
        throw new CryptoError('not a roll entry');
      }
      return { proof: this.proof.toDict(), public: this.public.toHex() };
    } catch (error) {
      if (error instanceof CryptoError) {
        throw new ValidationError(`roll entry cannot be encoded: ${error.message}`);
      }
      throw error;
    }
  }

  /** Strict decoding; throws ValidationError for anything malformed. */
  static fromObj(obj) {
    if (!hasExactKeys(obj, ['proof', 'public'])) throw new ValidationError('malformed roll entry');
    try {
      return new RollEntry(Point.fromHex(obj.public), SigmaProof.fromDict(obj.proof));
    } catch (error) {
      if (error instanceof CryptoError) throw new ValidationError(`malformed roll entry: ${error.message}`);
      throw error;
    }
  }
}

// -- the roll and its rings --------------------------------------------------------

function compare(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** The keys' encodings; all have 33 bytes, so their hex sorts as the bytes do. */
function encodings(keys) {
  const out = [];
  for (const key of keys) {
    if (!isUsablePoint(key)) {
      throw new ValidationError('a roll key must be a group element other than infinity');
    }
    out.push(key.toBytes());
  }
  return out;
}

function digestOf(encoded) {
  const distinct = new Map(encoded.map((encoding) => [toHex(encoding), encoding]));
  const sorted = Array.from(distinct.keys()).sort(compare);
  return taggedHash(TAG_DIGEST, ...sorted.map((hex) => distinct.get(hex)));
}

/**
 * Tagged hash of the *set* of keys: their distinct encodings, sorted.
 * Independent of the order the keys are given in and of repeats.  Throws
 * ValidationError for anything that is not an array of usable points.
 */
export function rollDigest(keys) {
  if (!Array.isArray(keys)) throw new ValidationError('the roll must be an array of keys');
  return digestOf(encodings(keys));
}

/**
 * The 32-byte x coordinate of a roll key: equal for `P` and `-P` only.
 * Whoever adds keys to a roll must refuse a key whose id is already there.
 * Throws ValidationError for anything that is not a usable point.
 */
export function rollKeyId(publicKey) {
  if (!isUsablePoint(publicKey)) {
    throw new ValidationError('a roll key must be a group element other than infinity');
  }
  return publicKey.toBytes().slice(1);
}

/**
 * Return `seed` if it is `null` (or `undefined`, returned as `null`) or
 * exactly RING_SEED_BYTES bytes in a Uint8Array.  Throws ValidationError for
 * anything else: a seed of the wrong length is refused rather than hashed,
 * so that a truncated or empty seed can never stand in for a real one.
 */
export function checkRingSeed(seed) {
  if (seed === null || seed === undefined) return null;
  if (!isBytes(seed) || seed.length !== RING_SEED_BYTES) {
    throw new ValidationError(`a ring seed is exactly ${RING_SEED_BYTES} bytes (or null)`);
  }
  return seed;
}

/**
 * Split a sealed roll into rings (see the top of this file for the rule).
 *
 * `keys` must be an Array of at least two distinct usable points, no two of
 * them with the same x coordinate (a key and its negation).  Every key ends
 * up in exactly one ring.  Deterministic, and independent of the order of
 * `keys`.  `seed` is `null` or exactly 32 bytes (see the top of this file).
 * Returns an array of arrays of points.  Throws ValidationError for invalid
 * arguments, a seed of another type or length included.
 */
export function assignRings(electionId, keys, ringSize, seed = null) {
  const election = checkElectionId(electionId);
  const size = checkRingSize(ringSize);
  const chosen = checkRingSeed(seed);
  if (!Array.isArray(keys)) throw new ValidationError('the roll must be an array of keys');
  const encoded = encodings(keys);
  if (encoded.length < MIN_ROLL_KEYS) throw new ValidationError(`a roll needs at least ${MIN_ROLL_KEYS} keys`);
  const byEncoding = new Map();
  encoded.forEach((encoding, index) => byEncoding.set(toHex(encoding), keys[index]));
  if (byEncoding.size !== encoded.length) throw new ValidationError('roll keys must be distinct');
  // An encoding is one sign byte and the x coordinate: P and -P differ in the
  // sign byte only.  Sealing such a roll would give one secret two votes.
  if (new Set(encoded.map((encoding) => toHex(encoding.subarray(1)))).size !== encoded.length) {
    throw new ValidationError(
      'two roll keys share an x-coordinate (a key and its negation): one secret key would get two votes',
    );
  }
  const digest = digestOf(encoded);
  const place = (encoding) =>
    chosen === null
      ? taggedHash(TAG_ORDER, election, digest, encoding)
      : taggedHash(TAG_ORDER_SEEDED, election, digest, chosen, encoding);
  // The hash decides the order; the encoding only breaks a hash collision.
  const ordered = encoded
    .map((encoding) => {
      const hex = toHex(encoding);
      return { hex, sortKey: toHex(place(encoding)) + hex };
    })
    .sort((a, b) => compare(a.sortKey, b.sortKey))
    .map((item) => item.hex);
  const runs = [];
  for (let start = 0; start < ordered.length; start += size) runs.push(ordered.slice(start, start + size));
  if (runs.length > 1 && runs[runs.length - 1].length < minRingMembers(size)) {
    const tail = runs.pop();
    runs[runs.length - 1] = runs[runs.length - 1].concat(tail);
  }
  return runs.map((run) => run.sort(compare).map((hex) => byEncoding.get(hex)));
}

/**
 * Index of the ring that contains `publicKey`.  Throws ValidationError if the
 * key is in none of them (it is not on the roll) or the arguments are not
 * rings and a point.
 */
export function ringOf(rings, publicKey) {
  if (!isUsablePoint(publicKey)) {
    throw new ValidationError('a voter key must be a group element other than infinity');
  }
  if (!Array.isArray(rings)) throw new ValidationError('rings must be an array of rings');
  for (let index = 0; index < rings.length; index++) {
    const ring = rings[index];
    if (!Array.isArray(ring)) throw new ValidationError('a ring must be an array of keys');
    if (ring.some((member) => Point.isPoint(member) && member.equals(publicKey))) return index;
  }
  throw new ValidationError('the key is not on the voter roll');
}
