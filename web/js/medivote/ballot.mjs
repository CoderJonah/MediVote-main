// Ballot mode `encrypted_ranking`: a sealed ranking under a ring signature.
//
// A port of medivote/protocol/ballot.py (the voter's side: casting and
// verifying; opening a ballot is the trustees' job and is not ported).
//
// A ballot is four things:
//
//     election_id   which election (and so which candidates, rule, trustees, chain)
//     ring_index    which ring of the roll the voter claims to be in
//     box           the ranking, sealed to the election key (kem.mjs)
//     signature     a linkable ring signature over a digest of the three above
//
// * The ring signature's link tag is the election id, so its key image is the
//   voter's nullifier for this election and nothing else.
// * The box is sealed under `ballotContext(electionId, keyImage)`, so nobody
//   can lift a box out of one ballot and cast it as their own.
// * The signature signs `hashObj` of `{box, election_id, ring_index}`.
//
// A ranking is one byte per candidate, most preferred first, padded to
// `nCandidates + 2` bytes: every ballot of an election has the same
// ciphertext length whether the ranking is complete, truncated or blank.
//
// `verifyRankedBallot` does not check that the key image is unused, that
// `ring` is the election's ring number `ballot.ringIndex`, or that the
// plaintext is a valid ranking (nobody can before the trustees open it).
//
// Errors: casting throws ValidationError for a broken protocol rule and
// CryptoError for a secret key that is not a scalar; decoding throws
// ValidationError; verifying returns `false`.  `castRankedBallot` is async
// because sealing uses Web Crypto.

import { fromHex, hasExactKeys, hashObj, taggedHash, toHex } from './codec.mjs';
import {
  ELECTION_ID_BYTES,
  ElectionConfig,
  MAX_CANDIDATES,
  MIN_CANDIDATES,
  MODE_ENCRYPTED_RANKING,
  ValidationError,
  checkElectionId,
} from './election.mjs';
import { CryptoError, EncodingError } from './errors.mjs';
import { baseMul, scalarToBytes } from './group.mjs';
import { bytesEqual, isBytes } from './hash.mjs';
import * as kem from './kem.mjs';
import { SealedBox } from './kem.mjs';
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
import { SigmaProof } from './sigma.mjs';

const TAG_CONTEXT = 'medivote/ballot/context';
const TAG_DIGEST = 'medivote/ballot/ranked/digest';
const TAG_HEDGE = 'medivote/ballot/ranked/hedge';
const BALLOT_KEYS = ['box', 'election_id', 'ring_index', 'signature'];

// -- the ranking as bytes ----------------------------------------------------------

/**
 * Check one ranking against `n` candidates and return a copy (the port of
 * `medivote.tally.validate_ranking`).  A ranking is an Array of distinct
 * integers in [0, n), possibly truncated, possibly empty.  Throws
 * ValidationError for anything else.
 */
export function validateRanking(ranking, n) {
  if (!Number.isSafeInteger(n)) throw new ValidationError('the number of candidates must be an integer');
  if (n < MIN_CANDIDATES || n > MAX_CANDIDATES) {
    throw new ValidationError(
      `the number of candidates must be between ${MIN_CANDIDATES} and ${MAX_CANDIDATES}`,
    );
  }
  if (!Array.isArray(ranking)) throw new ValidationError('a ranking must be an array of candidate indices');
  const seen = new Set();
  const out = [];
  for (let position = 0; position < ranking.length; position++) {
    const candidate = ranking[position]; // by index: a hole is `undefined`, not skipped
    if (!Number.isSafeInteger(candidate)) {
      throw new ValidationError('a ranking may contain only integer candidate indices');
    }
    if (candidate < 0 || candidate >= n) {
      throw new ValidationError('a ranking names a candidate that does not exist');
    }
    if (seen.has(candidate)) throw new ValidationError('a ranking names the same candidate twice');
    seen.add(candidate);
    out.push(candidate + 0); // -0 becomes 0
  }
  return out;
}

/** Length of every encoded ranking of an election with `nCandidates` candidates. */
export function rankingPlaintextBytes(nCandidates) {
  return nCandidates + kem.PAD_PREFIX_BYTES;
}

/** Length of every ballot ciphertext of such an election (plaintext plus the tag). */
export function ballotCiphertextBytes(nCandidates) {
  return rankingPlaintextBytes(nCandidates) + kem.TAG_BYTES;
}

/**
 * One byte per ranked candidate, padded to `nCandidates + 2` bytes.  Accepts
 * any ranking `validateRanking` accepts; whether an election allows
 * truncation is checked when a ballot is cast.  Throws ValidationError.
 */
export function encodeRanking(ranking, nCandidates) {
  const validated = validateRanking(ranking, nCandidates);
  return kem.pad(Uint8Array.from(validated), rankingPlaintextBytes(nCandidates));
}

/**
 * The ranking in a ballot's plaintext, or `null` if the ballot is spoiled:
 * wrong length, bad padding, a candidate that does not exist or appears
 * twice, or an incomplete ranking when the election does not allow
 * truncation.
 */
export function decodeRanking(data, config) {
  if (!(config instanceof ElectionConfig)) throw new ValidationError('not an election definition');
  const n = config.nCandidates;
  if (!isBytes(data) || data.length !== rankingPlaintextBytes(n)) return null;
  let ranking;
  try {
    ranking = Array.from(kem.unpad(data));
  } catch (error) {
    if (error instanceof CryptoError) return null;
    throw error;
  }
  if (new Set(ranking).size !== ranking.length || ranking.some((candidate) => candidate >= n)) return null;
  if (ranking.length !== n && !config.allowTruncation) return null;
  return ranking;
}

/** The context a ballot's box is sealed under: this election, this key image. */
export function ballotContext(electionId, keyImage) {
  if (!isUsablePoint(keyImage)) {
    throw new ValidationError('a key image must be a group element other than infinity');
  }
  return taggedHash(TAG_CONTEXT, checkElectionId(electionId), keyImage.toBytes());
}

// -- shared checks -----------------------------------------------------------------

/** The id of a valid `encrypted_ranking` election, else ValidationError. */
function electionIdOf(config) {
  if (!(config instanceof ElectionConfig)) throw new ValidationError('not an election definition');
  const electionId = config.electionId; // validates the whole definition
  if (config.ballotMode !== MODE_ENCRYPTED_RANKING) {
    throw new ValidationError('this election does not use encrypted_ranking ballots');
  }
  return electionId;
}

function boxOk(box, nCandidates) {
  if (!SealedBox.isSealedBox(box) || !isUsablePoint(box.ephemeral)) return false;
  const ciphertext = box.ciphertext;
  return (
    isBytes(ciphertext) &&
    ciphertext.length === ballotCiphertextBytes(nCandidates) &&
    SigmaProof.isSigmaProof(box.proof)
  );
}

/** What the ring signature signs: everything in the ballot except the signature. */
function signingDigest(electionId, ringIndex, box) {
  return hashObj(TAG_DIGEST, {
    box: box.toObj(),
    election_id: toHex(electionId),
    ring_index: ringIndex,
  });
}

// -- the ballot ----------------------------------------------------------------------

/**
 * An `encrypted_ranking` ballot.  Build one with `castRankedBallot`.
 * Constructing one by hand validates nothing; `verifyRankedBallot` rejects
 * whatever is not a valid ballot.
 */
export class RankedBallot {
  constructor(electionId, ringIndex, box, signature) {
    this.electionId = isBytes(electionId) ? Uint8Array.from(electionId) : electionId;
    this.ringIndex = ringIndex;
    this.box = box;
    this.signature = signature;
    Object.freeze(this);
  }

  /** The voter's nullifier for this election (from the ring signature). */
  get keyImage() {
    return this.signature.keyImage;
  }

  /** `{"box": {...}, "election_id": hex64, "ring_index": int, "signature": {...}}`. */
  toObj() {
    if (
      !isBytes(this.electionId) ||
      this.electionId.length !== ELECTION_ID_BYTES ||
      !isRingIndex(this.ringIndex) ||
      !SealedBox.isSealedBox(this.box) ||
      !isUsablePoint(this.box.ephemeral) ||
      !isBytes(this.box.ciphertext) ||
      !SigmaProof.isSigmaProof(this.box.proof) ||
      !RingSignature.isRingSignature(this.signature)
    ) {
      throw new ValidationError('ranked ballot cannot be encoded');
    }
    try {
      return {
        box: this.box.toObj(),
        election_id: toHex(this.electionId),
        ring_index: this.ringIndex,
        signature: this.signature.toObj(),
      };
    } catch (error) {
      if (error instanceof CryptoError) {
        throw new ValidationError(`ranked ballot cannot be encoded: ${error.message}`);
      }
      throw error;
    }
  }

  /**
   * Strict decoding against the election the ballot is for: the exact key
   * set, this election's id, a ciphertext of exactly this election's ballot
   * size and a signature for a ring size the election can have.  Throws
   * ValidationError for anything else.  Decoding verifies nothing.
   */
  static fromObj(obj, config) {
    const electionId = electionIdOf(config);
    if (!hasExactKeys(obj, BALLOT_KEYS)) throw new ValidationError('malformed ranked ballot');
    const size = ballotCiphertextBytes(config.nCandidates);
    try {
      if (!bytesEqual(fromHex(obj.election_id, ELECTION_ID_BYTES), electionId)) {
        throw new ValidationError('the ballot is for another election');
      }
      if (!isRingIndex(obj.ring_index)) throw new ValidationError('ring_index out of range');
      const box = SealedBox.fromObj(obj.box, size);
      if (box.ciphertext.length !== size) {
        throw new ValidationError('the ballot ciphertext has the wrong size for this election');
      }
      const signature = decodeRingSignature(obj.signature, config.ringSize);
      return new RankedBallot(electionId, obj.ring_index, box, signature);
    } catch (error) {
      if (error instanceof EncodingError || error instanceof CryptoError) {
        throw new ValidationError(`malformed ranked ballot: ${error.message}`);
      }
      throw error;
    }
  }
}

/**
 * Secret hedge material for the box of the ballot sealed under `context`: a
 * tagged hash of the voter's secret key and the ballot's context.  It goes
 * to `kem.seal` so that the box's ephemeral scalar does not depend on the
 * random number generator alone.  Never publish it.  (`seal_hedge` in
 * medivote/protocol/ballot.py.)
 */
export function sealHedge(secret, context) {
  if (!isBytes(context)) throw new ValidationError('a ballot context is bytes');
  return taggedHash(TAG_HEDGE, scalarToBytes(checkSecret(secret)), context);
}

/** The ranking as an array if this election accepts it on a ballot. */
export function checkBallotRanking(config, ranking) {
  const validated = validateRanking(ranking, config.nCandidates);
  if (validated.length !== config.nCandidates && !config.allowTruncation) {
    throw new ValidationError('this election requires every candidate to be ranked');
  }
  return validated;
}

/**
 * Seal `ranking` to the election key and sign it as an anonymous roll member.
 *
 * `rings` are the election's rings (`roll.assignRings`); the voter's ring is
 * found from `secret`.  The ranking must be complete unless the election
 * allows truncation.  Rejects with ValidationError if the election is not an
 * `encrypted_ranking` election, the ranking is not acceptable, or the key is
 * not in a usable ring; with CryptoError if `secret` is not a BigInt in
 * [1, N-1].
 */
export async function castRankedBallot(config, electionKey, rings, secret, ranking) {
  const electionId = electionIdOf(config);
  if (!isUsablePoint(electionKey)) {
    throw new ValidationError('the election key must be a group element other than infinity');
  }
  const choice = checkBallotRanking(config, ranking);
  const x = checkSecret(secret);
  const ringIndex = ringOf(rings, baseMul(x));
  const members = ringMembers(rings[ringIndex], config.ringSize);
  if (members === null) throw new ValidationError("the voter's ring is not a ring this election can have");
  const image = lsag.keyImage(x, electionId);
  const context = ballotContext(electionId, image);
  // The ranking is sealed with randomness hedged by the voter's own key: a
  // stuck or predictable generator must not let anyone test rankings against
  // the box.
  const box = await kem.seal(
    electionKey,
    encodeRanking(choice, config.nCandidates),
    context,
    sealHedge(x, context),
  );
  const signature = lsag.sign(signingDigest(electionId, ringIndex, box), members, x, electionId);
  return new RankedBallot(electionId, ringIndex, box, signature);
}

/**
 * True iff `ballot` is a well-formed ballot of this election signed by a
 * member of `ring`.
 *
 * Checks, cheapest first: the election is a valid `encrypted_ranking`
 * election and the ballot names it; the ring index is in range; `ring` has a
 * size the election's rings can have; the ciphertext has exactly this
 * election's ballot size; the box's proof of knowledge verifies for this
 * election key under this ballot's key image; the ring signature verifies
 * over everything else with the election id as link tag.
 *
 * Returns `false` and never throws.
 */
export function verifyRankedBallot(config, electionKey, ring, ballot) {
  let electionId;
  try {
    electionId = electionIdOf(config);
  } catch (error) {
    if (error instanceof ValidationError) return false;
    throw error;
  }
  if (!isUsablePoint(electionKey) || !(ballot instanceof RankedBallot)) return false;
  if (!isBytes(ballot.electionId) || !bytesEqual(ballot.electionId, electionId)) return false;
  if (!isRingIndex(ballot.ringIndex)) return false;
  const members = ringMembers(ring, config.ringSize);
  if (members === null) return false;
  const { box, signature } = ballot;
  if (!boxOk(box, config.nCandidates)) return false;
  if (
    !RingSignature.isRingSignature(signature) ||
    !isUsablePoint(signature.keyImage) ||
    !Array.isArray(signature.responses) ||
    signature.responses.length !== members.length
  ) {
    return false;
  }
  if (!kem.verifyBox(electionKey, box, ballotContext(electionId, signature.keyImage))) return false;
  let message;
  try {
    message = signingDigest(electionId, ballot.ringIndex, box);
  } catch (error) {
    if (error instanceof CryptoError || error instanceof EncodingError) return false;
    throw error;
  }
  return lsag.verify(message, members, signature, electionId);
}
