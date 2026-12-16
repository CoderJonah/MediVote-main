// Ballot mode `pairwise`: encrypted preference bits that are only ever opened as totals.
//
// A port of medivote/protocol/pairwise.py (the voter's side: casting and
// verifying; adding ballots up and reading the totals is the node's job).
//
// For every pair of candidates `i < j` the ballot carries an exponential
// ElGamal ciphertext, under the election key, of the bit
//
//     x_ij = 1 if the voter ranks i above j, else 0
//
// and, all for the allowed set {0, 1} (bitproof.mjs):
//
// * one proof per pair that its ciphertext holds a bit;
// * one proof per triple `i < j < k` that `ct_ij + ct_jk - ct_ik` holds a
//   bit, which rules out exactly the two cyclic settings of the three bits.
//
// Bits with no cyclic triple are the pairwise bits of exactly one strict
// ranking, so a ballot that verifies encodes one complete strict ranking.
//
// Every proof's context is a tagged hash of the election id, the ballot's
// key image and the pair or triple the proof is for; the ring signature (link
// tag: the election id) signs `hashObj` of the ballot without the signature.
//
// `verifyPairwiseBallot` does not check that the key image is unused or that
// `ring` is the election's ring number `ballot.ringIndex`.
//
// Cost: n(n-1)/2 bit proofs and n(n-1)(n-2)/6 triple proofs: 165 proofs for
// ten candidates, which is why the mode stops there.  `castPairwiseBallot` is
// synchronous and keeps the thread busy for that long.
//
// Errors: casting throws ValidationError for a broken protocol rule and
// CryptoError for a secret key that is not a scalar; decoding throws
// ValidationError; verifying returns `false`.

import * as bitproof from './bitproof.mjs';
import { SetMembershipProof } from './bitproof.mjs';
import { fromHex, hasExactKeys, hashObj, taggedHash, toHex } from './codec.mjs';
import {
  ELECTION_ID_BYTES,
  ElectionConfig,
  MAX_CANDIDATES,
  MIN_CANDIDATES,
  MODE_PAIRWISE,
  ValidationError,
} from './election.mjs';
import * as elgamal from './elgamal.mjs';
import { Ciphertext } from './elgamal.mjs';
import { CryptoError, EncodingError } from './errors.mjs';
import { N, baseMul, scalarToBytes } from './group.mjs';
import { bytesEqual, isBytes } from './hash.mjs';
import { validateRanking } from './ballot.mjs';
import * as lsag from './ring.mjs';
import { RingSignature } from './ring.mjs';
import {
  checkSecret,
  decodeRingSignature,
  isRingIndex,
  isUsablePoint,
  ringMembers,
  ringOf,
} from './roll.mjs';

const TAG_BIT = 'medivote/pairwise/bit';
const TAG_TRIPLE = 'medivote/pairwise/triple';
const TAG_DIGEST = 'medivote/pairwise/digest';
const TAG_HEDGE = 'medivote/pairwise/hedge';
const BALLOT_KEYS = ['bit_proofs', 'ciphertexts', 'election_id', 'ring_index', 'signature', 'triple_proofs'];
const BIT = Object.freeze([0n, 1n]);
const BRANCHES = BIT.length;
// A proof can fail to exist for one choice of randomness with negligible
// probability (a combined ciphertext or a simulated commitment at infinity).
const MAX_ATTEMPTS = 3;

// -- pairs and triples ---------------------------------------------------------------

function checkN(n) {
  if (!Number.isSafeInteger(n) || n < MIN_CANDIDATES || n > MAX_CANDIDATES) {
    throw new ValidationError(
      `the number of candidates must be between ${MIN_CANDIDATES} and ${MAX_CANDIDATES}`,
    );
  }
  return n;
}

function pairsOf(n) {
  const out = [];
  for (let i = 0; i < n; i++) for (let j = i + 1; j < n; j++) out.push([i, j]);
  return out;
}

function triplesOf(n) {
  const out = [];
  for (let i = 0; i < n; i++) {
    for (let j = i + 1; j < n; j++) for (let k = j + 1; k < n; k++) out.push([i, j, k]);
  }
  return out;
}

/** For each triple `[i, j, k]`: where `[i, j]`, `[j, k]` and `[i, k]` are in `pairs(n)`. */
function triplePositions(n) {
  const position = new Map(pairsOf(n).map(([i, j], index) => [i * n + j, index]));
  return triplesOf(n).map(([i, j, k]) => [
    position.get(i * n + j),
    position.get(j * n + k),
    position.get(i * n + k),
  ]);
}

/** Every `[i, j]` with `0 <= i < j < n`, in lexicographic order: the order of ciphertexts and bit proofs. */
export function pairs(n) {
  return pairsOf(checkN(n));
}

/** Every `[i, j, k]` with `0 <= i < j < k < n`, in lexicographic order: the order of triple proofs. */
export function triples(n) {
  return triplesOf(checkN(n));
}

/**
 * The bits a ballot encrypts: for each pair in `pairs(n)`, 1 if `i` is ranked
 * above `j`, else 0 (ordinary numbers).  The ranking must be complete and
 * strict.  Throws ValidationError.
 */
export function rankingBits(ranking, n) {
  const count = checkN(n);
  const validated = validateRanking(ranking, count);
  if (validated.length !== count) {
    throw new ValidationError('a pairwise ballot needs a complete ranking of every candidate');
  }
  const place = new Array(count);
  validated.forEach((candidate, position) => {
    place[candidate] = position;
  });
  return pairsOf(count).map(([i, j]) => (place[i] < place[j] ? 1 : 0));
}

// -- contexts and digests --------------------------------------------------------------

function bitContext(electionId, keyImage, i, j) {
  return taggedHash(TAG_BIT, electionId, keyImage.toBytes(), Uint8Array.of(i, j));
}

function tripleContext(electionId, keyImage, i, j, k) {
  return taggedHash(TAG_TRIPLE, electionId, keyImage.toBytes(), Uint8Array.of(i, j, k));
}

/** The id of a valid `pairwise` election, else ValidationError. */
function electionIdOf(config) {
  if (!(config instanceof ElectionConfig)) throw new ValidationError('not an election definition');
  const electionId = config.electionId; // validates the whole definition
  if (config.ballotMode !== MODE_PAIRWISE) {
    throw new ValidationError('this election does not use pairwise ballots');
  }
  return electionId;
}

/** Shape of one 0/1 proof: two challenges and two responses, all canonical scalars. */
function proofOk(proof) {
  if (!SetMembershipProof.isSetMembershipProof(proof)) return false;
  for (const scalars of [proof.challenges, proof.responses]) {
    if (!Array.isArray(scalars) || scalars.length !== BRANCHES) return false;
    if (!scalars.every((x) => typeof x === 'bigint' && x >= 0n && x < N)) return false;
  }
  return true;
}

function ciphertextOk(ct) {
  return Ciphertext.isCiphertext(ct) && isUsablePoint(ct.a) && isUsablePoint(ct.b);
}

/** Types, counts and ranges of everything but the signature; no group arithmetic. */
function bodyOk(ballot, n) {
  const nPairs = (n * (n - 1)) / 2;
  const nTriples = (n * (n - 1) * (n - 2)) / 6;
  return (
    isBytes(ballot.electionId) &&
    ballot.electionId.length === ELECTION_ID_BYTES &&
    isRingIndex(ballot.ringIndex) &&
    Array.isArray(ballot.ciphertexts) &&
    ballot.ciphertexts.length === nPairs &&
    ballot.ciphertexts.every(ciphertextOk) &&
    Array.isArray(ballot.bitProofs) &&
    ballot.bitProofs.length === nPairs &&
    ballot.bitProofs.every(proofOk) &&
    Array.isArray(ballot.tripleProofs) &&
    ballot.tripleProofs.length === nTriples &&
    ballot.tripleProofs.every(proofOk)
  );
}

function bodyObj(electionId, ringIndex, ciphertexts, bitProofs, tripleProofs) {
  return {
    bit_proofs: bitProofs.map((proof) => proof.toObj()),
    ciphertexts: ciphertexts.map((ct) => ct.toObj()),
    election_id: toHex(electionId),
    ring_index: ringIndex,
    triple_proofs: tripleProofs.map((proof) => proof.toObj()),
  };
}

/** What the ring signature signs: the encoded ballot without its signature. */
function signingDigest(body) {
  return hashObj(TAG_DIGEST, body);
}

const frozenCopy = (value) => (Array.isArray(value) ? Object.freeze(Array.from(value)) : value);

// -- the ballot ------------------------------------------------------------------------

/**
 * A `pairwise` ballot.  Build one with `castPairwiseBallot`.
 *
 * `ciphertexts` and `bitProofs` follow `pairs(n)`, `tripleProofs` follows
 * `triples(n)`.  Constructing one by hand validates nothing;
 * `verifyPairwiseBallot` rejects whatever is not a valid ballot.
 */
export class PairwiseBallot {
  constructor(electionId, ringIndex, ciphertexts, bitProofs, tripleProofs, signature) {
    this.electionId = isBytes(electionId) ? Uint8Array.from(electionId) : electionId;
    this.ringIndex = ringIndex;
    this.ciphertexts = frozenCopy(ciphertexts);
    this.bitProofs = frozenCopy(bitProofs);
    this.tripleProofs = frozenCopy(tripleProofs);
    this.signature = signature;
    Object.freeze(this);
  }

  /** The voter's nullifier for this election (from the ring signature). */
  get keyImage() {
    return this.signature.keyImage;
  }

  /** The canonical-JSON-safe form.  Throws ValidationError for a ballot that cannot be encoded. */
  toObj() {
    if (
      !isBytes(this.electionId) ||
      this.electionId.length !== ELECTION_ID_BYTES ||
      !isRingIndex(this.ringIndex) ||
      !RingSignature.isRingSignature(this.signature) ||
      ![this.ciphertexts, this.bitProofs, this.tripleProofs].every(Array.isArray) ||
      !this.ciphertexts.every(ciphertextOk) ||
      !this.bitProofs.every(proofOk) ||
      !this.tripleProofs.every(proofOk)
    ) {
      throw new ValidationError('pairwise ballot cannot be encoded');
    }
    try {
      const obj = bodyObj(this.electionId, this.ringIndex, this.ciphertexts, this.bitProofs, this.tripleProofs);
      obj.signature = this.signature.toObj();
      return obj;
    } catch (error) {
      if (error instanceof CryptoError) {
        throw new ValidationError(`pairwise ballot cannot be encoded: ${error.message}`);
      }
      throw error;
    }
  }

  /**
   * Strict decoding against the election the ballot is for: the exact key
   * set, this election's id, exactly one ciphertext and one two-branch proof
   * per pair, one two-branch proof per triple, and a signature for a ring
   * size the election can have.  The list lengths are checked before any
   * entry is decoded.  Throws ValidationError.  Decoding verifies nothing.
   */
  static fromObj(obj, config) {
    const electionId = electionIdOf(config);
    if (!hasExactKeys(obj, BALLOT_KEYS)) throw new ValidationError('malformed pairwise ballot');
    const n = config.nCandidates;
    const expected = {
      ciphertexts: (n * (n - 1)) / 2,
      bit_proofs: (n * (n - 1)) / 2,
      triple_proofs: (n * (n - 1) * (n - 2)) / 6,
    };
    for (const field of ['ciphertexts', 'bit_proofs', 'triple_proofs']) {
      if (!Array.isArray(obj[field]) || obj[field].length !== expected[field]) {
        throw new ValidationError(`a ballot of this election has exactly ${expected[field]} ${field}`);
      }
    }
    try {
      if (!bytesEqual(fromHex(obj.election_id, ELECTION_ID_BYTES), electionId)) {
        throw new ValidationError('the ballot is for another election');
      }
      if (!isRingIndex(obj.ring_index)) throw new ValidationError('ring_index out of range');
      const ciphertexts = Array.from(obj.ciphertexts, (item) => Ciphertext.fromObj(item));
      const bitProofs = Array.from(obj.bit_proofs, (item) => SetMembershipProof.fromObj(item, BRANCHES));
      const tripleProofs = Array.from(obj.triple_proofs, (item) =>
        SetMembershipProof.fromObj(item, BRANCHES),
      );
      const signature = decodeRingSignature(obj.signature, config.ringSize);
      return new PairwiseBallot(electionId, obj.ring_index, ciphertexts, bitProofs, tripleProofs, signature);
    } catch (error) {
      if (error instanceof EncodingError || error instanceof CryptoError) {
        throw new ValidationError(`malformed pairwise ballot: ${error.message}`);
      }
      throw error;
    }
  }
}

// -- casting ---------------------------------------------------------------------------

/** `ct_ij + ct_jk - ct_ik`: a ciphertext of `x_ij + x_jk - x_ik`. */
function combine(ciphertexts, [ij, jk, ik]) {
  return ciphertexts[ij].add(ciphertexts[jk]).sub(ciphertexts[ik]);
}

/**
 * Secret hedge material for the ciphertexts of one ballot, one per pair of
 * `pairs(n)`: a tagged hash of the voter's secret key, the context of the bit
 * proof at that position (election id, key image, the pair) and the number
 * of the attempt.  They go to `elgamal.encrypt`, so that no two positions
 * and no two different bits ever share encryption randomness, whatever the
 * random number generator does.  Never publish them.
 * (`encryption_hedges` in medivote/protocol/pairwise.py.)
 */
export function encryptionHedges(secret, electionId, keyImage, n, attempt = 0) {
  const x = scalarToBytes(checkSecret(secret));
  if (!Number.isSafeInteger(attempt) || attempt < 0 || attempt > 255) {
    throw new ValidationError('the attempt number must be an integer from 0 to 255');
  }
  return pairs(n).map(([i, j]) =>
    taggedHash(TAG_HEDGE, x, bitContext(electionId, keyImage, i, j), Uint8Array.of(attempt)),
  );
}

/**
 * Encrypt `bits` (one per pair) and make every proof an honest prover can
 * make.  Throws CryptoError if a proof cannot be made.  `hedges` (one per
 * pair, `encryptionHedges`) hedges the encryption randomness.
 */
function encryptAndProve(electionKey, electionId, keyImage, n, bits, hedges = null) {
  const pairList = pairsOf(n);
  const tripleList = triplesOf(n);
  if (bits.length !== pairList.length) throw new CryptoError('need one bit per pair');
  if (hedges !== null && hedges.length !== bits.length) throw new CryptoError('need one hedge per pair');
  const values = bits.map((bit) => BigInt(bit));
  const encrypted = values.map((bit, index) =>
    elgamal.encrypt(electionKey, bit, null, hedges === null ? null : hedges[index]),
  );
  const ciphertexts = encrypted.map(([ct]) => ct);
  const used = encrypted.map(([, r]) => r);
  const bitProofs = pairList.map(([i, j], index) =>
    bitproof.proveInSet(
      electionKey,
      ciphertexts[index],
      values[index],
      used[index],
      BIT,
      bitContext(electionId, keyImage, i, j),
    ),
  );
  const positions = triplePositions(n);
  const tripleProofs = tripleList.map(([i, j, k], index) => {
    const [a, b, c] = positions[index];
    return bitproof.proveInSet(
      electionKey,
      combine(ciphertexts, positions[index]),
      values[a] + values[b] - values[c],
      used[a] + used[b] - used[c],
      BIT,
      tripleContext(electionId, keyImage, i, j, k),
    );
  });
  return [ciphertexts, bitProofs, tripleProofs];
}

/**
 * Encrypt the pairwise bits of `ranking`, prove them consistent and ring-sign
 * the ballot.
 *
 * `ranking` must rank every candidate exactly once.  Throws ValidationError
 * if the election is not a `pairwise` election, the ranking is not complete
 * and strict, or the key is not in a usable ring; CryptoError if `secret` is
 * not a BigInt in [1, N-1].
 */
export function castPairwiseBallot(config, electionKey, rings, secret, ranking) {
  const electionId = electionIdOf(config);
  if (!isUsablePoint(electionKey)) {
    throw new ValidationError('the election key must be a group element other than infinity');
  }
  const n = config.nCandidates;
  const bits = rankingBits(ranking, n);
  const x = checkSecret(secret);
  const ringIndex = ringOf(rings, baseMul(x));
  const members = ringMembers(rings[ringIndex], config.ringSize);
  if (members === null) throw new ValidationError("the voter's ring is not a ring this election can have");
  const image = lsag.keyImage(x, electionId);
  for (let attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
    let parts;
    try {
      // Hedged with the voter's key, the position and the attempt: a stuck
      // generator must not make two ciphertexts share randomness (their
      // difference would show whether the two bits differ).
      const hedges = encryptionHedges(x, electionId, image, n, attempt);
      parts = encryptAndProve(electionKey, electionId, image, n, bits, hedges);
    } catch (error) {
      if (error instanceof CryptoError) continue; // other randomness next time (the attempt is hashed in)
      throw error;
    }
    const [ciphertexts, bitProofs, tripleProofs] = parts;
    const body = bodyObj(electionId, ringIndex, ciphertexts, bitProofs, tripleProofs);
    const signature = lsag.sign(signingDigest(body), members, x, electionId);
    return new PairwiseBallot(electionId, ringIndex, ciphertexts, bitProofs, tripleProofs, signature);
  }
  throw new ValidationError("could not build the ballot's proofs");
}

// -- verifying -------------------------------------------------------------------------

/**
 * True iff `ballot` is a valid ballot of this election signed by a member of
 * `ring`.
 *
 * Checks: the election is a valid `pairwise` election and the ballot names
 * it; the ring index is in range; `ring` has a size the election's rings can
 * have; there is exactly one ciphertext and one proof per pair and one proof
 * per triple; the ring signature verifies over everything else with the
 * election id as link tag; every ciphertext holds 0 or 1; every combination
 * `ct_ij + ct_jk - ct_ik` holds 0 or 1.
 *
 * Returns `false` and never throws.
 */
export function verifyPairwiseBallot(config, electionKey, ring, ballot) {
  let electionId;
  try {
    electionId = electionIdOf(config);
  } catch (error) {
    if (error instanceof ValidationError) return false;
    throw error;
  }
  if (!isUsablePoint(electionKey) || !(ballot instanceof PairwiseBallot)) return false;
  const n = config.nCandidates;
  if (!bodyOk(ballot, n) || !bytesEqual(ballot.electionId, electionId)) return false;
  const members = ringMembers(ring, config.ringSize);
  if (members === null) return false;
  const signature = ballot.signature;
  if (
    !RingSignature.isRingSignature(signature) ||
    !isUsablePoint(signature.keyImage) ||
    !Array.isArray(signature.responses) ||
    signature.responses.length !== members.length
  ) {
    return false;
  }
  let message;
  try {
    message = signingDigest(
      bodyObj(electionId, ballot.ringIndex, ballot.ciphertexts, ballot.bitProofs, ballot.tripleProofs),
    );
  } catch (error) {
    if (error instanceof CryptoError || error instanceof EncodingError) return false;
    throw error;
  }
  if (!lsag.verify(message, members, signature, electionId)) return false;

  // Triples first: a ballot whose bits are bits but not a ranking fails there.
  const image = signature.keyImage;
  const items = [];
  const positions = triplePositions(n);
  triplesOf(n).forEach(([i, j, k], index) => {
    items.push([
      electionKey,
      combine(ballot.ciphertexts, positions[index]),
      BIT,
      ballot.tripleProofs[index],
      tripleContext(electionId, image, i, j, k),
    ]);
  });
  pairsOf(n).forEach(([i, j], index) => {
    items.push([electionKey, ballot.ciphertexts[index], BIT, ballot.bitProofs[index], bitContext(electionId, image, i, j)]);
  });
  return bitproof.verifyInSetBatch(items);
}
