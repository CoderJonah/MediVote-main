// Linkable ring signatures (LSAG) over secp256k1.
//
// A port of medivote/crypto/ring.py; the scheme, tags and wire format are
// identical, so a signature made here verifies on the Python node and the
// other way round.
//
// A voter proves "I hold the secret key of one of the public keys in this
// ring" without revealing which one, and publishes a *key image* that is the
// same every time the same key signs under the same *link tag* (the election
// identifier).  A second ballot from the same voter carries a key image the
// chain has already seen.
//
// For a ring `P_0 .. P_{n-1}`, a signer who knows `x` with `P_pi = x*G`, and
// `H = linkBase(linkTag)`:
//
// * key image `I = x*H`;
// * the signer picks a nonce `k` and sets `L = k*G`, `R = k*H`;
// * walking the ring from `pi + 1` round to `pi`, each step turns the previous
//   commitments into the next challenge,
//   `c_{i+1} = Hash(ring digest, link tag, I, message, L_i, R_i)`, and every
//   other member gets a random response `s_i` with `L_i = s_i*G + c_i*P_i` and
//   `R_i = s_i*H + c_i*I`;
// * the signer closes the ring with `s_pi = k - c_pi*x`.
//
// The signature is `(I, c_0, s_0 .. s_{n-1})`.
//
// What the caller must get right
// ------------------------------
// * `linkTag` scopes linkability: it must be unique to the election (and to
//   the chain).
// * `message` must bind everything the signature authorises.  It is hashed
//   once per ring member, so pass a digest rather than megabytes.
// * The secret key must stay on the voter's device.  This module never logs
//   it and never puts it in an error message.
//
// Signer anonymity inside `sign`
// ------------------------------
// The nonce and every other member's response are derived with
// `sigma.deriveNonce` from the secret key, 32 fresh random bytes, the
// statement, the attempt number and the member's position, exactly as the
// Python signer does.  They used to come straight from the random number
// generator.  With a generator that is stuck, replayed or predictable that
// made every other member's response a value the observer already knows (or
// the same value several times over), and the one response that did not fit
// was the signer's: the signature named the voter.  Derived this way, an
// observer who knows the generator's whole output still cannot tell the
// simulated responses from the real one without the secret key.
//
// Limits: anonymity holds inside the ring only; the key image is a
// deterministic function of the secret key and the tag; the arithmetic is not
// constant time (see group.mjs).

import { hasExactKeys, taggedHash, toHex } from './codec.mjs';
import { CryptoError } from './errors.mjs';
import {
  G,
  N,
  Point,
  baseMul,
  hashToPoint,
  modN,
  multiMul,
  scalarFromHex,
  scalarToHex,
} from './group.mjs';
import { isBytes } from './hash.mjs';
import { challenge, deriveNonce } from './sigma.mjs';

export const MAX_RING_SIZE = 1024;

const LSAG = 'lsag'; // Fiat-Shamir and nonce tag of this proof type
const LSAG_SIMULATED = LSAG + '/sim-response'; // derivation tag of the other members' responses
const LINK_BASE = 'ring/link'; // hash-to-point tag of the per-election base H
const RING_DIGEST = 'medivote/ring/digest';

// -- input checks ----------------------------------------------------------------

function asBytes(value, what) {
  if (!isBytes(value)) throw new CryptoError(`${what} must be bytes`);
  return Uint8Array.from(value);
}

function secretScalar(secret) {
  if (typeof secret !== 'bigint' || secret <= 0n || secret >= N) {
    throw new CryptoError('secret key out of range');
  }
  return secret;
}

/** A non-zero scalar in canonical form (what `fromObj` would accept). */
function isScalar(value) {
  return typeof value === 'bigint' && value > 0n && value < N;
}

/**
 * Validate `ring` and return a snapshot: the members and their encodings.
 * A ring is an Array of 1 to MAX_RING_SIZE distinct points, none at infinity.
 */
function snapshot(ring) {
  if (!Array.isArray(ring) || ring.length > MAX_RING_SIZE) {
    throw new CryptoError(`a ring is an array of at most ${MAX_RING_SIZE} points`);
  }
  const members = Array.from(ring);
  if (members.length < 1) {
    throw new CryptoError(`a ring has between 1 and ${MAX_RING_SIZE} members`);
  }
  const encodings = [];
  const seen = new Set();
  for (const member of members) {
    if (!Point.isPoint(member) || member.isInfinity) {
      throw new CryptoError('every ring member must be a point other than infinity');
    }
    const encoding = member.toBytes();
    const hex = toHex(encoding);
    if (seen.has(hex)) throw new CryptoError('ring members must be distinct');
    seen.add(hex);
    encodings.push(encoding);
  }
  return { members, encodings };
}

function digestOf(encodings) {
  return taggedHash(RING_DIGEST, ...encodings);
}

/** Four-byte big-endian encoding of an attempt number or a ring position. */
function be32(value) {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value);
  return out;
}

/** What `fromObj` would accept, for a signature already known to be genuine. */
function wellFormed(signature) {
  return (
    Point.isPoint(signature.keyImage) &&
    !signature.keyImage.isInfinity &&
    isScalar(signature.c0) &&
    Array.isArray(signature.responses) &&
    signature.responses.length >= 1 &&
    signature.responses.length <= MAX_RING_SIZE &&
    signature.responses.every(isScalar)
  );
}

// -- public helpers ----------------------------------------------------------------

/**
 * Throw CryptoError unless `ring` can be signed and verified against.
 *
 * Duplicates are refused because a repeated key would give its owner two
 * positions for one key image and would let a single key pad a ring to make
 * it look larger than it is.
 */
export function checkRing(ring) {
  snapshot(ring);
}

/** Tagged hash of every member's 33-byte encoding, in ring order. */
export function ringDigest(ring) {
  return digestOf(snapshot(ring).encodings);
}

/** The second generator `H` for `linkTag`; nobody knows `log_G(H)`. */
export function linkBase(linkTag) {
  return hashToPoint(LINK_BASE, asBytes(linkTag, 'link tag'));
}

/** `secret * linkBase(linkTag)`: the nullifier of this key under this tag. */
export function keyImage(secret, linkTag) {
  return linkBase(linkTag).mul(secretScalar(secret));
}

// -- the signature object ------------------------------------------------------------

/**
 * `(key image, c_0, s_0 .. s_{n-1})` for a ring of `n` members.
 *
 * Constructing one does not validate it (so that `verify` can be handed
 * anything and answer `false`); `toObj` and `fromObj` do.  The object is
 * frozen and keeps its own frozen copy of the response array.
 */
export class RingSignature {
  // Present only on objects this constructor made; see `isRingSignature`.
  #made = true;

  /**
   * True only for an object made by this constructor: frozen, with plain data
   * properties and its own dense copy of the response array.  `instanceof`
   * would also accept `Object.create(RingSignature.prototype)`.
   */
  static isRingSignature(value) {
    return typeof value === 'object' && value !== null && #made in value;
  }

  constructor(keyImage, c0, responses) {
    this.keyImage = keyImage;
    this.c0 = c0;
    this.responses = Array.isArray(responses) ? Object.freeze(Array.from(responses)) : responses;
    Object.freeze(this);
  }

  _wellFormed() {
    return wellFormed(this);
  }

  /** `{"c0": hex64, "key_image": hex66, "s": [hex64, ...]}`. */
  toObj() {
    if (!wellFormed(this)) throw new CryptoError('ring signature cannot be encoded');
    return {
      c0: scalarToHex(this.c0),
      key_image: this.keyImage.toHex(),
      s: this.responses.map(scalarToHex),
    };
  }

  /**
   * Strict decoder; throws CryptoError for anything malformed.
   *
   * `expectedSize`, when given, is the ring size the signature must have been
   * made for.  The response list is size-checked before any entry is read.
   */
  static fromObj(obj, expectedSize = null) {
    const sized = expectedSize !== null && expectedSize !== undefined;
    if (sized && (!Number.isSafeInteger(expectedSize) || expectedSize < 1 || expectedSize > MAX_RING_SIZE)) {
      throw new CryptoError('expected ring size out of range');
    }
    if (!hasExactKeys(obj, ['c0', 'key_image', 's'])) throw new CryptoError('malformed ring signature');
    const raw = obj.s;
    if (!Array.isArray(raw) || raw.length < 1 || raw.length > MAX_RING_SIZE) {
      throw new CryptoError('malformed ring signature responses');
    }
    if (sized && raw.length !== expectedSize) {
      throw new CryptoError('ring signature is for another ring size');
    }
    return new RingSignature(
      Point.fromHex(obj.key_image),
      scalarFromHex(obj.c0),
      Array.from(raw, (item) => scalarFromHex(item)),
    );
  }

  equals(other) {
    return (
      RingSignature.isRingSignature(other) &&
      Point.isPoint(this.keyImage) &&
      this.keyImage.equals(other.keyImage) &&
      this.c0 === other.c0 &&
      Array.isArray(this.responses) &&
      Array.isArray(other.responses) &&
      this.responses.length === other.responses.length &&
      this.responses.every((s, i) => s === other.responses[i])
    );
  }
}

// -- signing and verifying -------------------------------------------------------------

/**
 * Build `sign` and `verify` on top of the given hash and randomness sources.
 *
 * The exported `sign` and `verify` use the real ones.  The tests use this to
 * rig a challenge to zero, which is the only way to exercise the checks that
 * guard against it.  Not part of the public API (index.mjs does not export
 * it).  `sources` is `{ challenge, deriveNonce }`; a `randomScalar` entry is
 * still accepted and no longer used (see "Signer anonymity" above).
 */
export function _withSources(sources) {
  /**
   * The challenge that follows commitments `(L, R)`, or 0n for "unusable".
   *
   * Zero is returned when a commitment is the point at infinity (it has no
   * encoding to hash) and, with probability about 2**-256, when the hash
   * itself is zero.  A zero challenge would drop the member's key and the
   * key image out of the next step, so the verifier rejects it and the
   * signer starts again.
   */
  function nextChallenge(statement, left, right) {
    if (left.isInfinity || right.isInfinity) return 0n;
    return sources.challenge(LSAG, ...statement, left.toBytes(), right.toBytes());
  }

  /**
   * One run of the signing algorithm; `null` if it hit an unusable value.
   *
   * Every scalar the signer picks, the nonce and the other members' responses
   * alike, comes from `deriveNonce`: a hash of the secret key, fresh random
   * bytes, the statement, the attempt number and (for a response) the
   * member's position.  The work done and the randomness consumed are the
   * same for every signer position.
   */
  function attempt(statement, members, index, secret, base, image, attemptNumber) {
    const size = members.length;
    const round = be32(attemptNumber);
    const nonce = sources.deriveNonce(secret, LSAG, ...statement, round);
    let c = nextChallenge(statement, baseMul(nonce), base.mul(nonce));
    let c0 = 0n;
    const responses = new Array(size).fill(0n);
    for (let step = 1; step < size; step++) {
      const i = (index + step) % size;
      if (c === 0n) return null;
      if (i === 0) c0 = c;
      const s = sources.deriveNonce(secret, LSAG_SIMULATED, ...statement, round, be32(i));
      responses[i] = s;
      c = nextChallenge(
        statement,
        multiMul([[s, G], [c, members[i]]]),
        multiMul([[s, base], [c, image]]),
      );
    }
    // `c` is now the challenge the signer's own position has to answer.
    if (c === 0n) return null;
    if (index === 0) c0 = c;
    const closing = modN(nonce - c * secret);
    if (closing === 0n) return null;
    responses[index] = closing;
    return new RingSignature(image, c0, responses);
  }

  /**
   * Sign `message` as an anonymous member of `ring` under `linkTag`.
   *
   * Throws CryptoError if the ring is invalid, the secret is not a scalar in
   * [1, N-1] or `baseMul(secret)` is not a ring member.  The signer's
   * position is found here; every member is compared so the search does not
   * stop early at the signer.
   */
  function sign(message, ring, secret, linkTag) {
    const msg = asBytes(message, 'message');
    const tag = asBytes(linkTag, 'link tag');
    const x = secretScalar(secret);
    const { members, encodings } = snapshot(ring);
    const publicKey = baseMul(x);
    const positions = [];
    members.forEach((member, i) => {
      if (member.equals(publicKey)) positions.push(i);
    });
    if (positions.length !== 1) {
      throw new CryptoError('the secret key does not belong to a ring member');
    }
    const base = linkBase(tag);
    const image = base.mul(x);
    const statement = [digestOf(encodings), tag, image.toBytes(), msg];
    for (let attemptNumber = 0; ; attemptNumber = (attemptNumber + 1) % 4294967296) {
      // a second pass needs a hash or a response to come out as zero; it
      // derives everything again under a new attempt number
      const signature = attempt(statement, members, positions[0], x, base, image, attemptNumber);
      if (signature !== null) return signature;
    }
  }

  /**
   * True iff `signature` is a valid ring signature on `message`.
   *
   * Does not throw: wrong types, an invalid ring, a signature of the wrong
   * size, a key image at infinity and zero or unreduced scalars all give
   * `false`, and all of those are checked before any curve arithmetic.  The
   * caller is responsible for checking that `signature.keyImage` has not
   * been used before under this `linkTag`.
   */
  function verify(message, ring, signature, linkTag) {
    if (!isBytes(message) || !isBytes(linkTag)) return false;
    if (!RingSignature.isRingSignature(signature)) return false;
    let ringSnapshot;
    try {
      ringSnapshot = snapshot(ring);
    } catch (error) {
      if (error instanceof CryptoError) return false;
      throw error;
    }
    const { members, encodings } = ringSnapshot;
    const responses = signature.responses;
    if (!Array.isArray(responses) || responses.length !== members.length) return false;
    if (!wellFormed(signature)) return false;
    const tag = Uint8Array.from(linkTag);
    const base = linkBase(tag);
    const image = signature.keyImage;
    const statement = [digestOf(encodings), tag, image.toBytes(), Uint8Array.from(message)];
    let c = signature.c0;
    for (let i = 0; i < members.length; i++) {
      const s = responses[i];
      c = nextChallenge(
        statement,
        multiMul([[s, G], [c, members[i]]]),
        multiMul([[s, base], [c, image]]),
      );
      if (c === 0n) return false;
    }
    return c === signature.c0;
  }

  return { sign, verify };
}

const real = _withSources({ challenge, deriveNonce });

export const sign = real.sign;
export const verify = real.verify;
