// A trustee's cryptography: making the election key together with the other
// trustees, a part of the ring seed, and opening the ballots.
//
// A port of medivote/protocol/dkg.py, protocol/beacon.py, protocol/decryption.py
// and the parts of crypto/threshold.py and crypto/shamir.py they stand on.  The
// reasoning (why each check is there, what fewer trustees than the threshold
// can learn) is in those files and is not repeated here; the names are theirs.
// tests/interop/test_js_trustee.py holds the two against each other.
//
// What the caller must see to, because nothing here can:
//
// * The file with `exportSecret` is saved BEFORE the commitment hash is
//   published.  It cannot be made again.
// * `receive`, `ringSeedShare` and `makeBatch` are given only what a committed
//   block of the chain holds, checked against the validators' signatures.
//   `makeBatch` multiplies whatever it is handed: given a single voter's
//   ballot while voting is open, it would help to open that ballot.
//   web/site/trustee.mjs reads everything through state proofs for this reason.
// * The arithmetic is not constant time (group.mjs), like the Python code's.

import { canonicalBytes, hasExactKeys, taggedHash, toHex } from './codec.mjs';
import { MAX_TRUSTEES, ValidationError, checkElectionId } from './election.mjs';
import { CryptoError, EncodingError, MediVoteError } from './errors.mjs';
import { G, INFINITY, N, Point, baseMul, hashToPoint, modN, multiMul, randomScalar, scalarInv, scalarToBytes } from './group.mjs';
import { bytesEqual, concatBytes, isBytes } from './hash.mjs';
import * as kem from './kem.mjs';
import { SigmaProof, challenge, dleqProve, dleqVerify, schnorrProve, schnorrVerify } from './sigma.mjs';

export const MAX_BATCH = 512;
export const SHARE_BOX_BYTES = 48; // a 32-byte share and the AES-GCM tag

const BLOB_MAGIC = Uint8Array.from([0x4d, 0x56, 0x44, 0x4b, 0x47, 0, 0, 1]); // "MVDKG" 0 0 1
const BLOB_HEAD = 8 + 32 + 1; // magic, binding, threshold

const usable = (point) => Point.isPoint(point) && !point.isInfinity;
const isIndex = (value, most = MAX_TRUSTEES) => Number.isSafeInteger(value) && value >= 1 && value <= most;
const isSecret = (value) => typeof value === 'bigint' && value > 0n && value < N;
const bigFromBytes = (bytes) => BigInt(`0x${toHex(bytes)}`);

function uint(value, length) {
  const out = new Uint8Array(length);
  let left = BigInt(value);
  for (let i = length - 1; i >= 0; i--, left >>= 8n) out[i] = Number(left & 255n);
  return out;
}

/** A polynomial (constant term first) at `x`. */
function evaluate(coefficients, x) {
  let value = 0n;
  for (let i = coefficients.length - 1; i >= 0; i--) value = modN(value * BigInt(x) + coefficients[i]);
  return value;
}

/** The same in the exponent: `sum(x**k * points[k])`. */
function evaluatePoints(points, x) {
  let power = 1n;
  return multiMul(points.map((point) => {
    const pair = [power, point];
    power = modN(power * BigInt(x));
    return pair;
  }));
}

/** The weight of trustee `index` among `indices` when their shares are combined. */
export function lagrange(index, indices) {
  let top = 1n;
  let bottom = 1n;
  for (const other of indices) {
    if (other === index) continue;
    top = modN(top * BigInt(other));
    bottom = modN(bottom * modN(BigInt(other - index)));
  }
  return modN(top * scalarInv(bottom));
}

// -- commitments ------------------------------------------------------------------------

function pokContext(electionId, threshold, n, index, coefficients) {
  return taggedHash(
    'medivote/threshold/dkg-pok',
    taggedHash('medivote/dkg/ceremony', electionId),
    Uint8Array.of(threshold, n, index),
    ...coefficients.map((point) => point.toBytes()),
  );
}

/** A trustee's public commitment to its polynomial. */
export class DkgCommitment {
  constructor(index, coefficients, proof) {
    this.index = index;
    this.coefficients = Object.freeze([...coefficients]);
    this.proof = proof;
    Object.freeze(this);
  }

  toObj() {
    return { coefficients: this.coefficients.map((point) => point.toHex()), index: this.index, proof: this.proof.toDict() };
  }

  static fromObj(obj) {
    if (!hasExactKeys(obj, ['coefficients', 'index', 'proof']) || !isIndex(obj.index, 255)) throw new ValidationError('malformed DKG commitment');
    if (!Array.isArray(obj.coefficients) || obj.coefficients.length < 1 || obj.coefficients.length > 255) throw new ValidationError('malformed DKG commitment');
    try {
      return new DkgCommitment(obj.index, obj.coefficients.map((hex) => Point.fromHex(hex)), SigmaProof.fromDict(obj.proof));
    } catch (error) {
      if (error instanceof MediVoteError) throw new ValidationError('malformed DKG commitment');
      throw error;
    }
  }
}

export function commitmentHash(electionId, commitment, salt) {
  if (!isBytes(salt) || salt.length !== 32) throw new CryptoError('a commitment salt is exactly 32 bytes');
  return taggedHash('medivote/dkg/commitment-hash', checkElectionId(electionId), salt, canonicalBytes(commitment.toObj()));
}

export function verifyCommitment(electionId, threshold, n, commitment) {
  if (!(commitment instanceof DkgCommitment) || !isIndex(commitment.index, n)) return false;
  if (commitment.coefficients.length !== threshold || !commitment.coefficients.every(usable)) return false;
  return schnorrVerify(commitment.coefficients[0], commitment.proof, pokContext(electionId, threshold, n, commitment.index, commitment.coefficients));
}

/** One checked commitment from every trustee, in index order, or ValidationError. */
function ordered(electionId, threshold, n, commitments) {
  if (!Array.isArray(commitments) || commitments.length !== n) throw new ValidationError('need one commitment from every trustee');
  const out = new Array(n).fill(null);
  for (const commitment of commitments) {
    if (!verifyCommitment(electionId, threshold, n, commitment)) throw new ValidationError('a commitment does not verify');
    if (out[commitment.index - 1] !== null) throw new ValidationError('two commitments of one trustee');
    out[commitment.index - 1] = commitment;
  }
  return out;
}

/** `{electionKey, verificationKeys}` that follow from every trustee's commitment. */
export function ceremonyResult(electionId, threshold, n, commitments) {
  const all = ordered(checkElectionId(electionId), threshold, n, commitments);
  const totals = Array.from({ length: threshold }, (_, k) => all.reduce((sum, commitment) => sum.add(commitment.coefficients[k]), INFINITY));
  const verificationKeys = Array.from({ length: n }, (_, i) => evaluatePoints(totals, i + 1));
  if (![...totals, ...verificationKeys].every(usable)) throw new ValidationError('degenerate ceremony');
  return { electionKey: totals[0], verificationKeys };
}

// -- sealed shares ------------------------------------------------------------------------

const shareContext = (electionId, dealer, recipient) => taggedHash('medivote/dkg/share', electionId, Uint8Array.of(dealer, recipient));
const slot = (dealer, recipient) => (recipient < dealer ? recipient - 1 : recipient - 2);

/** Decode a dealer's shares message: `{dealer, boxes}`. */
export function decodeShares(obj) {
  if (!hasExactKeys(obj, ['boxes', 'dealer']) || !isIndex(obj.dealer, 255) || !Array.isArray(obj.boxes) || obj.boxes.length > 254) throw new ValidationError('malformed DKG shares message');
  const boxes = obj.boxes.map((item) => {
    try {
      return kem.SealedBox.fromObj(item, SHARE_BOX_BYTES);
    } catch (error) {
      if (error instanceof MediVoteError) throw new ValidationError('malformed sealed share');
      throw error;
    }
  });
  if (!boxes.every((box) => box.ciphertext.length === SHARE_BOX_BYTES)) throw new ValidationError('a sealed share is exactly 48 bytes of ciphertext');
  return { dealer: obj.dealer, boxes };
}

export const encodeShares = (shares) => ({ boxes: shares.boxes.map((box) => box.toObj()), dealer: shares.dealer });

export function verifyShares(electionId, transportKeys, shares) {
  const n = transportKeys.length;
  if (!isIndex(shares.dealer, n) || shares.boxes.length !== n - 1) return false;
  return transportKeys.every((key, i) => i + 1 === shares.dealer || kem.verifyBox(key, shares.boxes[slot(shares.dealer, i + 1)], shareContext(electionId, shares.dealer, i + 1)));
}

// -- one point times a share, proven ---------------------------------------------------------

function partial(purpose, electionId, base, index, share) {
  const context = taggedHash('medivote/beacon/context', new TextEncoder().encode(purpose), electionId, base.toBytes());
  const proof = dleqProve(share, G, base, taggedHash('medivote/threshold/partial', context, Uint8Array.of(index)));
  return { index, point: base.mul(share).toHex(), proof: proof.toDict() };
}

function verifyPartial(purpose, electionId, base, verificationKeys, obj) {
  if (!hasExactKeys(obj, ['index', 'point', 'proof']) || !isIndex(obj.index, verificationKeys.length)) return false;
  const context = taggedHash('medivote/beacon/context', new TextEncoder().encode(purpose), electionId, base.toBytes());
  try {
    return dleqVerify(G, verificationKeys[obj.index - 1], base, Point.fromHex(obj.point), SigmaProof.fromDict(obj.proof), taggedHash('medivote/threshold/partial', context, Uint8Array.of(obj.index)));
  } catch (error) {
    if (error instanceof MediVoteError) return false;
    throw error;
  }
}

const readyBase = (electionId) => hashToPoint('election/share-proof-base', electionId);
export const ringSeedBase = (electionId, rollDigest) => hashToPoint('election/ring-seed-base', electionId, rollDigest);

export const verifyReadyProof = (electionId, keys, obj) => verifyPartial('dkg-ready', electionId, readyBase(electionId), keys, obj);
export const verifyRingSeedShare = (electionId, rollDigest, keys, obj) => verifyPartial('ring-seed', electionId, ringSeedBase(electionId, rollDigest), keys, obj);

/** `secret * base` for every base, from `{index: [points]}` of at least `threshold` trustees.  Verifies nothing. */
export function combineShares(threshold, contributions) {
  const chosen = [...contributions.keys()].sort((a, b) => a - b).slice(0, threshold);
  if (chosen.length < threshold) throw new CryptoError('not enough trustees to reach the threshold');
  const weights = chosen.map((index) => lagrange(index, chosen));
  return contributions.get(chosen[0]).map((_, k) => multiMul(chosen.map((index, i) => [weights[i], contributions.get(index)[k]])));
}

/** The ring seed `{seed, point}` from verified shares of at least `threshold` trustees. */
export function ringSeed(electionId, threshold, partials) {
  const [point] = combineShares(threshold, new Map(partials.map((obj) => [obj.index, [Point.fromHex(obj.point)]])));
  return { seed: taggedHash('medivote/election/ring-seed', electionId, point.toBytes()), point };
}

// -- opening the ballots --------------------------------------------------------------------

function batchStatement(electionId, trustee, first, key, bases, points) {
  const context = taggedHash('medivote/decryption/context', electionId, Uint8Array.of(trustee), uint(first, 8));
  const seed = taggedHash('medivote/decryption/statement', context, key.toBytes(), uint(bases.length, 4), ...bases.map((p) => p.toBytes()), ...points.map((p) => p.toBytes()));
  const coefficients = bases.map((_, k) => {
    for (let attempt = 0; ; attempt++) {
      const rho = challenge('decryption/batch-coefficient', seed, uint(k, 4), uint(attempt, 4));
      if (rho !== 0n) return rho;
    }
  });
  return { coefficients, proofContext: taggedHash('medivote/decryption/proof', context, seed) };
}

/** Every base times `share`, with one proof for all of them: the `batch` of a `decrypt_share`. */
export function makeBatch(electionId, trustee, share, first, bases) {
  checkElectionId(electionId);
  if (!isIndex(trustee) || !isSecret(share)) throw new CryptoError('unusable trustee index or share');
  if (!Number.isSafeInteger(first) || first < 0) throw new CryptoError('unusable first position');
  if (!Array.isArray(bases) || bases.length < 1 || bases.length > MAX_BATCH || !bases.every(usable)) throw new CryptoError('a batch has between 1 and 512 bases, none of them the identity');
  const points = bases.map((base) => base.mul(share));
  const { coefficients, proofContext } = batchStatement(electionId, trustee, first, baseMul(share), bases, points);
  const proof = dleqProve(share, G, multiMul(bases.map((base, k) => [coefficients[k], base])), proofContext);
  return { first_position: first, points: points.map((point) => point.toHex()), proof: proof.toDict(), trustee };
}

/** The points of `batch` if it holds for exactly these bases and this verification key, else `null`. */
export function verifyBatch(electionId, verificationKey, bases, batch) {
  if (!hasExactKeys(batch, ['first_position', 'points', 'proof', 'trustee']) || !isIndex(batch.trustee) || !Number.isSafeInteger(batch.first_position) || batch.first_position < 0) return null;
  if (!Array.isArray(batch.points) || batch.points.length !== bases.length || bases.length < 1 || bases.length > MAX_BATCH || !bases.every(usable)) return null;
  try {
    const points = batch.points.map((hex) => Point.fromHex(hex));
    const { coefficients, proofContext } = batchStatement(electionId, batch.trustee, batch.first_position, verificationKey, bases, points);
    const sum = (list) => multiMul(list.map((point, k) => [coefficients[k], point]));
    return dleqVerify(G, verificationKey, sum(bases), sum(points), SigmaProof.fromDict(batch.proof), proofContext) ? points : null;
  } catch (error) {
    if (error instanceof MediVoteError) return null;
    throw error;
  }
}

// -- one trustee in one ceremony -------------------------------------------------------------

/** The port of `dkg.TrusteeSession`.  Its secrets are private fields; `exportSecret` is what the state file holds. */
export class TrusteeSession {
  #transportSecret;
  #coefficients;
  #final = null;
  #shares = null;

  constructor(electionId, threshold, transportKeys, index, transportSecret, { coefficients = null, proof = null } = {}) {
    this.electionId = Uint8Array.from(checkElectionId(electionId));
    const n = transportKeys.length;
    if (!isIndex(n) || !isIndex(threshold, n) || !isIndex(index, n)) throw new CryptoError('need 1 <= threshold <= trustees, and a trustee of this election');
    if (!transportKeys.every(usable) || new Set(transportKeys.map((key) => key.toHex())).size !== n) throw new CryptoError('the transport keys must be distinct points');
    if (!isSecret(transportSecret) || !baseMul(transportSecret).equals(transportKeys[index - 1])) throw new CryptoError('the transport secret does not belong to this trustee');
    this.threshold = threshold;
    this.n = n;
    this.index = index;
    this.transportKeys = Object.freeze([...transportKeys]);
    this.#transportSecret = transportSecret;
    this.#coefficients = coefficients ?? Array.from({ length: threshold }, () => randomScalar());
    const points = this.#coefficients.map((a) => baseMul(a));
    this.commitment = new DkgCommitment(index, points, proof ?? schnorrProve(this.#coefficients[0], pokContext(this.electionId, threshold, n, index, points)));
    Object.freeze(this);
  }

  get commitSalt() {
    return taggedHash('medivote/dkg/commitment-salt', this.electionId, Uint8Array.of(this.index), ...this.#coefficients.map((a) => scalarToBytes(a)));
  }

  get commitHash() {
    return commitmentHash(this.electionId, this.commitment, this.commitSalt);
  }

  /** The sealed shares for the other trustees, as an object: the same message every time it is asked. */
  async shares() {
    if (this.#shares === null) {
      const boxes = [];
      for (let recipient = 1; recipient <= this.n; recipient++) {
        if (recipient === this.index) continue;
        boxes.push(await kem.seal(this.transportKeys[recipient - 1], scalarToBytes(evaluate(this.#coefficients, recipient)), shareContext(this.electionId, this.index, recipient)));
      }
      this.#shares = encodeShares({ dealer: this.index, boxes });
    }
    return this.#shares;
  }

  /**
   * Check everyone's messages (decoded, one from each trustee).  Resolves to
   * `[]` when every share is good, and the final share is then ready; else to
   * the complaints to publish, as objects.  Rejects, revealing nothing, for a
   * set of messages the chain cannot have accepted.
   */
  async receive(commitments, messages) {
    const all = ordered(this.electionId, this.threshold, this.n, commitments);
    const own = all[this.index - 1].coefficients;
    if (!own.every((point, k) => point.equals(this.commitment.coefficients[k]))) throw new ValidationError("the commitment published for this trustee is not this file's");
    const byDealer = new Map(messages.map((message) => [message.dealer, message]));
    if (messages.length !== this.n || byDealer.size !== this.n) throw new ValidationError('need one shares message from every trustee');
    let total = evaluate(this.#coefficients, this.index);
    const bad = [];
    for (let dealer = 1; dealer <= this.n; dealer++) {
      if (dealer === this.index) continue;
      const message = byDealer.get(dealer);
      if (message === undefined || message.boxes.length !== this.n - 1) throw new ValidationError('a shares message has the wrong number of boxes');
      const box = message.boxes[slot(dealer, this.index)];
      const context = shareContext(this.electionId, dealer, this.index);
      // A box that was not made for this slot is never opened and never complained about: it could be a copy of another one.
      if (!kem.verifyBox(this.transportKeys[this.index - 1], box, context)) throw new ValidationError('a box addressed to this trustee failed verification');
      let value = null;
      try {
        const plain = await kem.openBox(this.#transportSecret, box, context);
        if (plain.length === 32) value = bigFromBytes(plain);
      } catch (error) {
        if (!(error instanceof MediVoteError)) throw error;
      }
      if (value === null || value >= N || !baseMul(value).equals(evaluatePoints(all[dealer - 1].coefficients, this.index))) bad.push([dealer, box]);
      else total = modN(total + value);
    }
    if (bad.length > 0) {
      this.#final = null;
      return bad.map(([dealer, box]) => this.#complaint(dealer, box));
    }
    const { verificationKeys } = ceremonyResult(this.electionId, this.threshold, this.n, all);
    if (total === 0n || !baseMul(total).equals(verificationKeys[this.index - 1])) throw new ValidationError('the final share does not match its verification key');
    this.#final = total;
    return [];
  }

  #complaint(dealer, box) {
    const context = taggedHash('medivote/dkg/complaint', this.electionId, Uint8Array.of(dealer, this.index), box.ciphertext);
    return {
      complainer: this.index,
      dealer,
      proof: dleqProve(this.#transportSecret, G, box.ephemeral, context).toDict(),
      shared: kem.sharedPoint(this.#transportSecret, box).toHex(),
    };
  }

  get hasShare() {
    return this.#final !== null;
  }

  /** This trustee's public verification key: what the chain must hold for it. */
  get verificationKey() {
    return baseMul(this.#finalShare());
  }

  #finalShare() {
    if (this.#final === null) throw new ValidationError('no final share: the ceremony has not succeeded for this trustee');
    return this.#final;
  }

  readyProof() {
    return partial('dkg-ready', this.electionId, readyBase(this.electionId), this.index, this.#finalShare());
  }

  ringSeedShare(rollDigest) {
    if (!isBytes(rollDigest) || rollDigest.length !== 32) throw new CryptoError('a roll digest is exactly 32 bytes');
    return partial('ring-seed', this.electionId, ringSeedBase(this.electionId, rollDigest), this.index, this.#finalShare());
  }

  decryptionBatch(first, bases) {
    return makeBatch(this.electionId, this.index, this.#finalShare(), first, bases);
  }

  // -- the state file ---------------------------------------------------------------------------

  #binding() {
    return taggedHash('medivote/dkg/session', this.electionId, Uint8Array.of(this.threshold, this.n, this.index), ...this.transportKeys.map((key) => key.toBytes()));
  }

  /** The bytes of `TrusteeSession.export_secret`: whoever reads them can act as this trustee.  Encrypt them. */
  exportSecret() {
    const { c, s } = this.commitment.proof;
    const tail = this.#final === null ? [Uint8Array.of(0)] : [Uint8Array.of(1), scalarToBytes(this.#final)];
    return concatBytes(BLOB_MAGIC, this.#binding(), Uint8Array.of(this.threshold), ...this.#coefficients.map((a) => scalarToBytes(a)), scalarToBytes(c), scalarToBytes(s), ...tail);
  }

  static restore(electionId, threshold, transportKeys, index, transportSecret, blob) {
    const end = BLOB_HEAD + (threshold + 2) * 32;
    if (!isBytes(blob) || (blob.length !== end + 1 && blob.length !== end + 33) || !bytesEqual(blob.slice(0, 8), BLOB_MAGIC) || blob[BLOB_HEAD - 1] !== threshold) {
      throw new EncodingError('not a session of this election');
    }
    const scalars = Array.from({ length: threshold + 2 }, (_, i) => bigFromBytes(blob.slice(BLOB_HEAD + 32 * i, BLOB_HEAD + 32 * (i + 1))));
    const coefficients = scalars.slice(0, threshold);
    if (!coefficients.every(isSecret) || scalars.some((value) => value >= N)) throw new EncodingError('a session holds a scalar out of range');
    const session = new TrusteeSession(electionId, threshold, transportKeys, index, transportSecret, { coefficients, proof: new SigmaProof(scalars[threshold], scalars[threshold + 1]) });
    if (!bytesEqual(blob.slice(8, 40), session.#binding())) throw new ValidationError('the file belongs to another election or another trustee');
    if (!verifyCommitment(session.electionId, threshold, session.n, session.commitment)) throw new ValidationError('the file holds a proof that does not verify');
    const state = blob[end];
    if (state === 1 && blob.length === end + 33) {
      const final = bigFromBytes(blob.slice(end + 1));
      if (!isSecret(final)) throw new EncodingError('a session holds a share out of range');
      session.#final = final;
    } else if (state !== 0 || blob.length !== end + 1) throw new EncodingError('a session has an invalid state');
    return session;
  }

  toString() {
    return `TrusteeSession(index=${this.index}, n=${this.n}, threshold=${this.threshold})`;
  }

  toJSON() {
    return { index: this.index, n: this.n, threshold: this.threshold }; // never a secret
  }
}
