// Verifiable sealed boxes: hashed ElGamal KEM + AES-256-GCM + proof of knowledge.
//
// A port of medivote/crypto/kem.py; a box sealed here opens on the Python
// node and the other way round.
//
// Construction
// ------------
//     r   random scalar,  R = r*G  (the "ephemeral" point),  S = r*K
//     key = HKDF-SHA256(ikm = S, salt = H_salt(R, K, context), info = "medivote/kem/key")
//     ct  = AES-256-GCM(key, nonce = 0^96, plaintext, aad = H_aad(R, K, context))
//     proof = Schnorr proof of knowledge of r for R,
//             with Schnorr context H_pok(K, context, ct)
//
// `H_*` are tagged hashes.  The proof makes the box non-malleable: nobody can
// reuse `R` with another ciphertext, change the ciphertext, or copy a box into
// another context or to another recipient without knowing `r`.
//
// HKDF and AES-GCM come from Web Crypto (`crypto.subtle`), which is
// asynchronous, so `seal`, `openBox` and `openWithSharedPoint` return
// promises.  `verifyBox`, `sharedPoint`, `pad` and `unpad` are synchronous.
// The AES key is derived straight into a non-extractable CryptoKey: its bytes
// never exist as a JavaScript value.
//
// What the caller must provide
// ----------------------------
// * `context` (a Uint8Array) must identify the slot the box is for.  A box is
//   only as bound as its context: two slots that share a context can swap
//   whole boxes.
// * Never compute `sharedPoint` for, or publish a decryption share of, a box
//   that did not pass `verifyBox` under the right recipient and context.
//   `open*` check this themselves.
// * The plaintext length is visible (ciphertext length minus 16).  Use `pad`
//   when the length must not leak.
// * AES-GCM is not key committing; anyone opening a box for others must use a
//   shared point that is proven correct, never one that merely decrypts.

import { fromHex, hasExactKeys, taggedHash, toHex } from './codec.mjs';
import { CryptoError, EncodingError, InvalidProof } from './errors.mjs';
import { N, Point, baseMul, hashToScalar, randomScalar } from './group.mjs';
import { isBytes, utf8 } from './hash.mjs';
import { SigmaProof, deriveNonce, schnorrProve, schnorrVerify } from './sigma.mjs';

export const MAX_PLAINTEXT_BYTES = 65536;
export const TAG_BYTES = 16;
export const MAX_CIPHERTEXT_BYTES = MAX_PLAINTEXT_BYTES + TAG_BYTES;
export const KEY_BYTES = 32;
export const PAD_PREFIX_BYTES = 2;

const TAG_SALT = 'medivote/kem/salt';
const TAG_AAD = 'medivote/kem/aad';
const TAG_POK = 'medivote/kem/pok';
const HKDF_INFO = utf8('medivote/kem/key');
const EPHEMERAL = 'kem/ephemeral';
const EPHEMERAL_HEDGED = 'kem/ephemeral/hedged';
const TAG_HEDGE = 'kem/hedge';

/** Fewest and most bytes of hedge material `seal` accepts. */
export const MIN_HEDGE_BYTES = 32;
export const MAX_HEDGE_BYTES = 1024;

// A fixed nonce is safe here because every AES key is used to encrypt exactly
// once: the key is derived from the shared point of a fresh ephemeral scalar
// and salted with (R, K, context), so two seal() calls never share a key
// unless they draw the same ephemeral scalar, and the scalar derivation below
// is hedged against even that.  Never reuse a key from this module with a
// second message.
const NONCE = new Uint8Array(12);

const FIELDS = ['ct', 'ephemeral', 'proof'];

function isPoint(value) {
  return Point.isPoint(value) && !value.isInfinity;
}

function isInt(value) {
  return Number.isSafeInteger(value);
}

function checkSecret(secret) {
  if (typeof secret !== 'bigint' || secret <= 0n || secret >= N) {
    throw new CryptoError('secret key must be a scalar in [1, N-1]');
  }
}

function saltOf(ephemeral, recipient, context) {
  return taggedHash(TAG_SALT, ephemeral.toBytes(), recipient.toBytes(), context);
}

function aadOf(ephemeral, recipient, context) {
  return taggedHash(TAG_AAD, ephemeral.toBytes(), recipient.toBytes(), context);
}

/**
 * Schnorr context of the proof of knowledge.  The Schnorr challenge itself
 * hashes the base `G`, the statement `R` and the commitment; this adds
 * everything else the box consists of.
 */
function pokContext(recipient, context, ciphertext) {
  return taggedHash(TAG_POK, recipient.toBytes(), context, ciphertext);
}

/** HKDF-SHA256 of the shared point into a non-extractable AES-256-GCM key. */
async function deriveKey(shared, ephemeral, recipient, context) {
  const subtle = globalThis.crypto.subtle;
  const material = await subtle.importKey('raw', shared.toBytes(), 'HKDF', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: saltOf(ephemeral, recipient, context), info: HKDF_INFO },
    material,
    { name: 'AES-GCM', length: 8 * KEY_BYTES },
    false,
    ['encrypt', 'decrypt'],
  );
}

function gcmParameters(ephemeral, recipient, context) {
  return {
    name: 'AES-GCM',
    iv: NONCE,
    additionalData: aadOf(ephemeral, recipient, context),
    tagLength: 8 * TAG_BYTES,
  };
}

// Set inside the class below: reads a box's private ciphertext (not a copy).
let ciphertextOf;

/**
 * A ciphertext for one recipient key with a proof that its maker knows `r`.
 *
 * Construct boxes with `seal` or `fromObj`.  A box built by hand is not
 * validated here; `verifyBox` rejects anything unusable.  The box is
 * immutable: it keeps a private copy of the ciphertext and `ciphertext`
 * returns a fresh copy each time.
 */
export class SealedBox {
  #ciphertext;

  static {
    // The private bytes themselves, for this module only.  `box.ciphertext`
    // is a getter on the prototype: a subclass could answer it differently
    // each time it is read, so that the bytes verified are not the bytes
    // decrypted.  The private field cannot be overridden.
    ciphertextOf = (box) => box.#ciphertext;
  }

  /**
   * True only for an object made by this constructor.  `instanceof` would
   * also accept `Object.create(SealedBox.prototype)`, which has no ciphertext
   * at all.
   */
  static isSealedBox(value) {
    return typeof value === 'object' && value !== null && #ciphertext in value;
  }

  constructor(ephemeral, ciphertext, proof) {
    this.ephemeral = ephemeral;
    this.#ciphertext = isBytes(ciphertext) ? Uint8Array.from(ciphertext) : ciphertext;
    this.proof = proof;
    Object.freeze(this);
  }

  get ciphertext() {
    return isBytes(this.#ciphertext) ? Uint8Array.from(this.#ciphertext) : this.#ciphertext;
  }

  /** `{"ct": hex, "ephemeral": hex66, "proof": {"c": hex64, "s": hex64}}`. */
  toObj() {
    if (!Point.isPoint(this.ephemeral) || !isBytes(this.#ciphertext) || !SigmaProof.isSigmaProof(this.proof)) {
      throw new CryptoError('sealed box cannot be encoded');
    }
    return {
      ct: toHex(this.#ciphertext),
      ephemeral: this.ephemeral.toHex(),
      proof: this.proof.toDict(),
    };
  }

  /**
   * Strict decoding.  Throws CryptoError for anything malformed.
   *
   * `maxCiphertextBytes` lets a caller that knows the expected size (a padded
   * ballot, a 32-byte share) refuse larger boxes early.  Decoding does not
   * verify the proof: call `verifyBox`.
   */
  static fromObj(obj, maxCiphertextBytes = MAX_CIPHERTEXT_BYTES) {
    const limit = maxCiphertextBytes;
    if (!isInt(limit) || limit < TAG_BYTES || limit > MAX_CIPHERTEXT_BYTES) {
      throw new CryptoError('ciphertext size limit out of range');
    }
    if (!hasExactKeys(obj, FIELDS)) throw new CryptoError('malformed sealed box');
    const ctHex = obj.ct;
    if (typeof ctHex !== 'string' || ctHex.length > 2 * limit) {
      throw new CryptoError('sealed box ciphertext is too large or not a string');
    }
    let ciphertext;
    try {
      ciphertext = fromHex(ctHex);
    } catch (error) {
      if (error instanceof EncodingError) {
        throw new CryptoError('sealed box ciphertext is not lowercase hex');
      }
      throw error;
    }
    if (ciphertext.length < TAG_BYTES) {
      throw new CryptoError('sealed box ciphertext is shorter than its authentication tag');
    }
    return new SealedBox(Point.fromHex(obj.ephemeral), ciphertext, SigmaProof.fromDict(obj.proof));
  }

  equals(other) {
    if (!SealedBox.isSealedBox(other)) return false;
    const mine = this.#ciphertext;
    const theirs = other.#ciphertext;
    return (
      Point.isPoint(this.ephemeral) &&
      this.ephemeral.equals(other.ephemeral) &&
      isBytes(mine) &&
      isBytes(theirs) &&
      mine.length === theirs.length &&
      mine.every((byte, i) => byte === theirs[i]) &&
      SigmaProof.isSigmaProof(this.proof) &&
      this.proof.equals(other.proof)
    );
  }
}

/**
 * Encrypt `plaintext` to `recipient` and prove knowledge of the ephemeral secret.
 *
 * `hedge` is optional secret material of the sealer, 32 to 1024 bytes (for a
 * ballot: a hash of the voter's key and the ballot's context).  With it the
 * ephemeral scalar is a hash of the hedge, 32 fresh random bytes, the
 * recipient, the context and the plaintext, so a random number generator
 * whose output is stuck or known to an attacker no longer lets anyone
 * recompute the scalar by guessing the plaintext.  Same derivation as the
 * Python reference; the box has the same format either way.
 */
export async function seal(recipient, plaintext, context, hedge = null) {
  if (!isPoint(recipient)) {
    throw new CryptoError('recipient key must be a group element other than infinity');
  }
  if (!isBytes(plaintext) || plaintext.length > MAX_PLAINTEXT_BYTES) {
    throw new CryptoError('plaintext must be at most 65536 bytes');
  }
  if (!isBytes(context)) throw new CryptoError('context must be bytes');
  plaintext = Uint8Array.from(plaintext);
  context = Uint8Array.from(context);
  let r;
  if (hedge === null || hedge === undefined) {
    // Hedged ephemeral scalar: fresh randomness hashed together with the
    // recipient, context and plaintext.  With a healthy RNG it is uniform; if
    // the RNG ever repeats, two different messages still get different keys,
    // which is what the fixed AES-GCM nonce relies on.
    r = deriveNonce(randomScalar(), EPHEMERAL, recipient.toBytes(), context, plaintext);
  } else {
    if (!isBytes(hedge) || hedge.length < MIN_HEDGE_BYTES || hedge.length > MAX_HEDGE_BYTES) {
      throw new CryptoError(`hedge material must be ${MIN_HEDGE_BYTES} to ${MAX_HEDGE_BYTES} bytes`);
    }
    // The same, with a secret of the sealer in place of the bare draw: the
    // fresh bytes come from deriveNonce itself.
    r = deriveNonce(
      hashToScalar(TAG_HEDGE, Uint8Array.from(hedge)),
      EPHEMERAL_HEDGED,
      recipient.toBytes(),
      context,
      plaintext,
    );
  }
  const ephemeral = baseMul(r);
  const shared = recipient.mul(r);
  const key = await deriveKey(shared, ephemeral, recipient, context);
  const ciphertext = new Uint8Array(
    await globalThis.crypto.subtle.encrypt(gcmParameters(ephemeral, recipient, context), key, plaintext),
  );
  const proof = schnorrProve(r, pokContext(recipient, context, ciphertext));
  return new SealedBox(ephemeral, ciphertext, proof);
}

/**
 * Public check: the box is well formed and was made for this recipient and context.
 *
 * Returns `false` for anything invalid and does not throw.  It does not, and
 * cannot, check that the ciphertext decrypts: only the recipient (or someone
 * given the shared point) can do that.
 */
export function verifyBox(recipient, box, context) {
  if (!isPoint(recipient) || !isBytes(context)) return false;
  if (!SealedBox.isSealedBox(box) || !isPoint(box.ephemeral)) return false;
  const ciphertext = ciphertextOf(box);
  if (!isBytes(ciphertext)) return false;
  if (ciphertext.length < TAG_BYTES || ciphertext.length > MAX_CIPHERTEXT_BYTES) return false;
  const proof = box.proof;
  if (!SigmaProof.isSigmaProof(proof) || typeof proof.c !== 'bigint' || typeof proof.s !== 'bigint') {
    return false;
  }
  return schnorrVerify(box.ephemeral, proof, pokContext(recipient, Uint8Array.from(context), ciphertext));
}

/**
 * `secret * R`: the point from which the box's key is derived.
 *
 * `secret` is the recipient's key or one trustee's share of it.  This
 * function cannot verify the box (it has neither the recipient key nor the
 * context), so the caller must have checked `verifyBox` first: multiplying a
 * secret into an unverified point and publishing the result would decrypt
 * other people's boxes for an attacker.
 */
export function sharedPoint(secret, box) {
  checkSecret(secret);
  if (!SealedBox.isSealedBox(box) || !isPoint(box.ephemeral)) {
    throw new CryptoError('sealed box has no usable ephemeral point');
  }
  return box.ephemeral.mul(secret);
}

/** Authenticated decryption of a box that already passed `verifyBox`. */
async function decryptBox(recipient, shared, box, context) {
  const key = await deriveKey(shared, box.ephemeral, recipient, context);
  let plaintext;
  try {
    plaintext = await globalThis.crypto.subtle.decrypt(
      gcmParameters(box.ephemeral, recipient, context),
      key,
      Uint8Array.from(ciphertextOf(box)),
    );
  } catch (error) {
    throw new CryptoError('sealed box failed authentication');
  }
  return new Uint8Array(plaintext);
}

/**
 * Open a box from its shared point, without the recipient's secret.
 *
 * Rejects with InvalidProof (a CryptoError) if the box does not pass
 * `verifyBox`, and with a plain CryptoError if the box is valid but the
 * ciphertext does not authenticate under `shared`: either the shared point is
 * wrong, or whoever sealed the box encrypted garbage.  A caller judging a
 * complaint must therefore be sure of `shared` (a DLEQ proof that
 * `log_G(recipient) == log_R(shared)`) before blaming the sealer.
 */
export async function openWithSharedPoint(recipient, shared, box, context) {
  if (!verifyBox(recipient, box, context)) throw new InvalidProof('sealed box failed verification');
  if (!isPoint(shared)) {
    throw new CryptoError('shared point must be a group element other than infinity');
  }
  return decryptBox(recipient, shared, box, Uint8Array.from(context));
}

/** Open a box sealed to `secret * G`.  Rejects with CryptoError on any failure. */
export async function openBox(secret, box, context) {
  checkSecret(secret);
  const recipient = baseMul(secret);
  // Verify before the secret touches the attacker-supplied point.
  if (!verifyBox(recipient, box, context)) throw new InvalidProof('sealed box failed verification');
  return decryptBox(recipient, box.ephemeral.mul(secret), box, Uint8Array.from(context));
}

// -- padding ----------------------------------------------------------------------

/** Pad to exactly `size` bytes: 2-byte big-endian length, the data, zero bytes. */
export function pad(plaintext, size) {
  if (!isBytes(plaintext)) throw new CryptoError('plaintext must be bytes');
  if (!isInt(size) || size < PAD_PREFIX_BYTES || size > MAX_PLAINTEXT_BYTES) {
    throw new CryptoError('padded size must be between 2 and 65536 bytes');
  }
  const room = size - PAD_PREFIX_BYTES;
  if (plaintext.length > room) throw new CryptoError('plaintext does not fit in the padded size');
  const out = new Uint8Array(size);
  out[0] = plaintext.length >> 8;
  out[1] = plaintext.length & 0xff;
  out.set(plaintext, PAD_PREFIX_BYTES);
  return out;
}

/** Inverse of `pad`.  Strict: one valid padding per `(data, size)`. */
export function unpad(padded) {
  if (!isBytes(padded) || padded.length < PAD_PREFIX_BYTES || padded.length > MAX_PLAINTEXT_BYTES) {
    throw new CryptoError('padded data must be between 2 and 65536 bytes');
  }
  const end = PAD_PREFIX_BYTES + ((padded[0] << 8) | padded[1]);
  if (end > padded.length) throw new CryptoError('padding length prefix exceeds the data');
  for (let i = end; i < padded.length; i++) {
    if (padded[i] !== 0) throw new CryptoError('padding bytes must be zero');
  }
  return Uint8Array.from(padded.subarray(PAD_PREFIX_BYTES, end));
}
