// The voter's key and its file: scrypt + AES-256-GCM, the format of
// medivote/crypto/keystore.py, so a key made in the browser is read by the
// Python tools (`VoterKey.load`) and the other way round.
//
// File format (version 1; the file is the canonical JSON of this flat object,
// no white space, keys sorted, exactly these eleven fields):
//
//     {"cipher": "aes-256-gcm", "ct": hex, "kdf": "scrypt", "kind": "voter",
//      "n": int, "nonce": hex(12), "p": 1, "public": hex(33), "r": 8,
//      "salt": hex(16), "version": 1}
//
//     key = scrypt(NFKC(password) as UTF-8, salt, N=n, r=8, p=1, dkLen=32)
//     ct  = AES-256-GCM(key, nonce, secret, aad)          (ciphertext || 16-byte tag)
//     aad = taggedHash("medivote/keystore/aad", canonical JSON of
//           {cipher, kdf, kind, n, p, public, r, salt, version})
//
// `secret` is the 32-byte big-endian scalar; `public` is the compressed public
// key in hex.  `n` is a power of two in [2**10, 2**20]; this module writes
// 2**15 (32 MiB of memory, the Python default) and, like Python, refuses to
// read a file that asks for more than 2**17 unless the caller raises the
// limit: the cost field is read before anything is authenticated, so whoever
// can write the file chooses what one attempt costs.
//
// Why scrypt in plain JavaScript: browsers have no scrypt (Web Crypto offers
// PBKDF2 only) and the Python keystore reads nothing but scrypt.  `scrypt`
// below is RFC 7914 written out (PBKDF2-HMAC-SHA256 with one iteration around
// Salsa20/8 ROMix) and is tested against the RFC's vectors, against Node's
// own scrypt and against Python.  AES-GCM comes from Web Crypto.
//
// Things to know
// --------------
// * `kind` and `public` are readable without the password and are authentic
//   only after `decryptKey` succeeds.
// * A wrong password and a modified file are indistinguishable by design:
//   both reject with CryptoError(DECRYPT_FAILED).
// * A VoterKey keeps its secret in a private field: it is not enumerable, not
//   in `JSON.stringify`, not in `toString`, and nothing here stores it
//   (no localStorage, no cookies, no network).  JavaScript cannot wipe
//   memory: the secret lives until the page is closed.
// * The scrypt here is not constant time and is several times slower than a
//   native one (about a second at n = 2**15); an attacker guessing passwords
//   uses a native one.  Choose a long password.

import { ElectionConfig, MODE_ENCRYPTED_RANKING, MODE_PAIRWISE, ValidationError, checkElectionId } from './election.mjs';
import { canonicalBytes, canonicalLoads, fromHex, hasExactKeys, taggedHash, toHex } from './codec.mjs';
import { CryptoError, EncodingError } from './errors.mjs';
import { Point, baseMul, randomBytes, randomScalar, scalarFromBytes, scalarToBytes } from './group.mjs';
import { concatBytes, isBytes, isWellFormed, sha256, utf8 } from './hash.mjs';
import { castRankedBallot } from './ballot.mjs';
import { castPairwiseBallot } from './pairwise.mjs';
import * as lsag from './ring.mjs';
import { RollEntry, checkSecret, provePossession } from './roll.mjs';

export const FORMAT_VERSION = 1;
export const KDF_NAME = 'scrypt';
export const CIPHER_NAME = 'aes-256-gcm';
export const SCRYPT_R = 8;
export const SCRYPT_P = 1;
export const SCRYPT_DKLEN = 32;
export const MIN_SCRYPT_N = 2 ** 10;
export const MAX_SCRYPT_N = 2 ** 20;
export const DEFAULT_SCRYPT_N = 2 ** 15;
export const DEFAULT_MAX_DECRYPT_SCRYPT_N = 2 ** 17;
export const SALT_BYTES = 16;
export const NONCE_BYTES = 12;
export const TAG_BYTES = 16;
export const MAX_SECRET_BYTES = 16384;
export const MAX_KIND_CHARS = 64;
export const MAX_PUBLIC_CHARS = 1024;
export const MAX_KEYFILE_BYTES = 64 * 1024;
/** The `kind` label of a voter key file (medivote.protocol.voter.KEY_KIND). */
export const KEY_KIND = 'voter';

export const DECRYPT_FAILED = 'wrong password or corrupted key file';
export const KDF_FAILED = 'scrypt key derivation failed (not enough memory?)';
export const KDF_TOO_COSTLY =
  'key file asks for more scrypt work than allowed; ' +
  'pass maxScryptN to accept it if this key was written with a higher cost';

const TAG_AAD = 'medivote/keystore/aad';
const FIELDS = ['cipher', 'ct', 'kdf', 'kind', 'n', 'nonce', 'p', 'public', 'r', 'salt', 'version'];

// -- HMAC-SHA256 and one-iteration PBKDF2 (the outer layer of scrypt) -----------------

function hmacSha256(key, message) {
  const block = new Uint8Array(64);
  block.set(key.length > 64 ? sha256(key) : key);
  const inner = new Uint8Array(64);
  const outer = new Uint8Array(64);
  for (let i = 0; i < 64; i++) {
    inner[i] = block[i] ^ 0x36;
    outer[i] = block[i] ^ 0x5c;
  }
  return sha256(concatBytes(outer, sha256(concatBytes(inner, message))));
}

/** PBKDF2-HMAC-SHA256 with an iteration count of one: all that scrypt needs. */
function pbkdf2Once(password, salt, length) {
  const out = new Uint8Array(length);
  const counter = new Uint8Array(4);
  for (let block = 1, offset = 0; offset < length; block++, offset += 32) {
    new DataView(counter.buffer).setUint32(0, block);
    const digest = hmacSha256(password, concatBytes(salt, counter));
    out.set(digest.subarray(0, Math.min(32, length - offset)), offset);
  }
  return out;
}

// -- Salsa20/8, BlockMix and ROMix (RFC 7914 sections 3 to 5) ---------------------------

/** Salsa20/8 on the 16 words at `x[at..at+16]`, in place. */
function salsa208(x, at) {
  let x0 = x[at], x1 = x[at + 1], x2 = x[at + 2], x3 = x[at + 3];
  let x4 = x[at + 4], x5 = x[at + 5], x6 = x[at + 6], x7 = x[at + 7];
  let x8 = x[at + 8], x9 = x[at + 9], x10 = x[at + 10], x11 = x[at + 11];
  let x12 = x[at + 12], x13 = x[at + 13], x14 = x[at + 14], x15 = x[at + 15];
  let u;
  for (let round = 0; round < 4; round++) {
    u = (x0 + x12) | 0; x4 ^= (u << 7) | (u >>> 25);
    u = (x4 + x0) | 0; x8 ^= (u << 9) | (u >>> 23);
    u = (x8 + x4) | 0; x12 ^= (u << 13) | (u >>> 19);
    u = (x12 + x8) | 0; x0 ^= (u << 18) | (u >>> 14);
    u = (x5 + x1) | 0; x9 ^= (u << 7) | (u >>> 25);
    u = (x9 + x5) | 0; x13 ^= (u << 9) | (u >>> 23);
    u = (x13 + x9) | 0; x1 ^= (u << 13) | (u >>> 19);
    u = (x1 + x13) | 0; x5 ^= (u << 18) | (u >>> 14);
    u = (x10 + x6) | 0; x14 ^= (u << 7) | (u >>> 25);
    u = (x14 + x10) | 0; x2 ^= (u << 9) | (u >>> 23);
    u = (x2 + x14) | 0; x6 ^= (u << 13) | (u >>> 19);
    u = (x6 + x2) | 0; x10 ^= (u << 18) | (u >>> 14);
    u = (x15 + x11) | 0; x3 ^= (u << 7) | (u >>> 25);
    u = (x3 + x15) | 0; x7 ^= (u << 9) | (u >>> 23);
    u = (x7 + x3) | 0; x11 ^= (u << 13) | (u >>> 19);
    u = (x11 + x7) | 0; x15 ^= (u << 18) | (u >>> 14);
    u = (x0 + x3) | 0; x1 ^= (u << 7) | (u >>> 25);
    u = (x1 + x0) | 0; x2 ^= (u << 9) | (u >>> 23);
    u = (x2 + x1) | 0; x3 ^= (u << 13) | (u >>> 19);
    u = (x3 + x2) | 0; x0 ^= (u << 18) | (u >>> 14);
    u = (x5 + x4) | 0; x6 ^= (u << 7) | (u >>> 25);
    u = (x6 + x5) | 0; x7 ^= (u << 9) | (u >>> 23);
    u = (x7 + x6) | 0; x4 ^= (u << 13) | (u >>> 19);
    u = (x4 + x7) | 0; x5 ^= (u << 18) | (u >>> 14);
    u = (x10 + x9) | 0; x11 ^= (u << 7) | (u >>> 25);
    u = (x11 + x10) | 0; x8 ^= (u << 9) | (u >>> 23);
    u = (x8 + x11) | 0; x9 ^= (u << 13) | (u >>> 19);
    u = (x9 + x8) | 0; x10 ^= (u << 18) | (u >>> 14);
    u = (x15 + x14) | 0; x12 ^= (u << 7) | (u >>> 25);
    u = (x12 + x15) | 0; x13 ^= (u << 9) | (u >>> 23);
    u = (x13 + x12) | 0; x14 ^= (u << 13) | (u >>> 19);
    u = (x14 + x13) | 0; x15 ^= (u << 18) | (u >>> 14);
  }
  x[at] += x0; x[at + 1] += x1; x[at + 2] += x2; x[at + 3] += x3;
  x[at + 4] += x4; x[at + 5] += x5; x[at + 6] += x6; x[at + 7] += x7;
  x[at + 8] += x8; x[at + 9] += x9; x[at + 10] += x10; x[at + 11] += x11;
  x[at + 12] += x12; x[at + 13] += x13; x[at + 14] += x14; x[at + 15] += x15;
}

/** scryptBlockMix on the 32*r words of `block`, in place; `scratch` has 32*r + 16 words. */
function blockMix(block, scratch, r) {
  const words = 32 * r;
  const x = words; // the running 16-word state lives at the end of scratch
  for (let i = 0; i < 16; i++) scratch[x + i] = block[words - 16 + i];
  for (let i = 0; i < 2 * r; i++) {
    for (let k = 0; k < 16; k++) scratch[x + k] ^= block[16 * i + k];
    salsa208(scratch, x);
    // Even blocks go to the first half of the result, odd ones to the second.
    const to = 16 * ((i >> 1) + (i & 1 ? r : 0));
    for (let k = 0; k < 16; k++) scratch[to + k] = scratch[x + k];
  }
  for (let i = 0; i < words; i++) block[i] = scratch[i];
}

const pause = () => new Promise((resolve) => setTimeout(resolve, 0));
const STEPS_BETWEEN_PAUSES = 4096;

/** scryptROMix on one 128*r-byte block (as 32*r little-endian words), in place. */
async function roMix(block, n, r, memory, scratch, tick) {
  const words = 32 * r;
  for (let i = 0; i < n; i++) {
    memory.set(block, i * words);
    blockMix(block, scratch, r);
    if ((i + 1) % STEPS_BETWEEN_PAUSES === 0) await tick();
  }
  for (let i = 0; i < n; i++) {
    const j = (block[words - 16] & (n - 1)) * words; // Integerify(X) mod N, N a power of two
    for (let k = 0; k < words; k++) block[k] ^= memory[j + k];
    blockMix(block, scratch, r);
    if ((i + 1) % STEPS_BETWEEN_PAUSES === 0) await tick();
  }
}

/**
 * scrypt (RFC 7914): `dkLen` bytes from `password` and `salt` (Uint8Arrays).
 *
 * `n` is a power of two in [2, 2**20]; `r` and `p` are positive with
 * `r * p < 2**30` and at most 1 GiB of working memory (128 * r * n bytes).
 * Async only so that a page stays responsive: the work is done in slices and
 * `onProgress(fraction)` is called between them.  Rejects with CryptoError
 * for unusable parameters and when the memory cannot be had.
 */
export async function scrypt(password, salt, n, r, p, dkLen, onProgress = null) {
  if (!isBytes(password) || !isBytes(salt)) throw new CryptoError('scrypt password and salt must be bytes');
  const isCount = (value, max) => Number.isSafeInteger(value) && value >= 1 && value <= max;
  if (!isCount(n, MAX_SCRYPT_N) || n < 2 || (n & (n - 1)) !== 0) {
    throw new CryptoError('scrypt n must be a power of two in [2, 2**20]');
  }
  if (!isCount(r, 2 ** 10) || !isCount(p, 2 ** 20) || r * p >= 2 ** 30 || 128 * r * n > 2 ** 30) {
    throw new CryptoError('scrypt r or p out of range');
  }
  if (!isCount(dkLen, 2 ** 16)) throw new CryptoError('scrypt output length out of range');
  if (onProgress !== null && typeof onProgress !== 'function') throw new CryptoError('onProgress must be a function');

  const words = 32 * r;
  const blocks = pbkdf2Once(password, salt, 128 * r * p);
  let memory;
  try {
    memory = new Uint32Array(n * words);
  } catch (error) {
    throw new CryptoError(KDF_FAILED);
  }
  const scratch = new Uint32Array(words + 16);
  const block = new Uint32Array(words);
  const view = new DataView(blocks.buffer);
  let done = 0;
  const total = 2 * n * p;
  const tick = async () => {
    done += STEPS_BETWEEN_PAUSES;
    if (onProgress !== null) onProgress(Math.min(1, done / total));
    await pause();
  };
  for (let i = 0; i < p; i++) {
    const offset = 128 * r * i;
    for (let k = 0; k < words; k++) block[k] = view.getUint32(offset + 4 * k, true);
    await roMix(block, n, r, memory, scratch, tick);
    for (let k = 0; k < words; k++) view.setUint32(offset + 4 * k, block[k], true);
  }
  const key = pbkdf2Once(password, blocks, dkLen);
  memory.fill(0);
  block.fill(0);
  scratch.fill(0);
  blocks.fill(0);
  if (onProgress !== null) onProgress(1);
  return key;
}

// -- the key file object ------------------------------------------------------------------

function isValidN(n) {
  return Number.isSafeInteger(n) && n >= MIN_SCRYPT_N && n <= MAX_SCRYPT_N && (n & (n - 1)) === 0;
}

/** 1 to 64 printable ASCII characters (Python: `isascii() and isprintable()`). */
function isValidKind(kind) {
  return typeof kind === 'string' && /^[\x20-\x7e]{1,64}$/.test(kind);
}

/** A string of at most 1024 code points that has a UTF-8 encoding. */
function isValidPublic(text) {
  if (typeof text !== 'string' || text.length > 2 * MAX_PUBLIC_CHARS || !isWellFormed(text)) return false;
  let count = 0;
  for (const _ of text) count++; // code points, as Python counts
  return count <= MAX_PUBLIC_CHARS;
}

/** NFKC-normalised UTF-8 password; refuses non-strings, broken Unicode and the empty password. */
function passwordBytes(password) {
  if (typeof password !== 'string') throw new CryptoError('password must be a string');
  if (!isWellFormed(password)) throw new CryptoError('password is not valid Unicode');
  const data = utf8(password.normalize('NFKC'));
  if (data.length === 0) throw new CryptoError('password must not be empty');
  return data;
}

function aad(kind, publicLabel, n, salt) {
  return taggedHash(
    TAG_AAD,
    canonicalBytes({
      cipher: CIPHER_NAME,
      kdf: KDF_NAME,
      kind,
      n,
      p: SCRYPT_P,
      public: publicLabel,
      r: SCRYPT_R,
      salt: toHex(salt),
      version: FORMAT_VERSION,
    }),
  );
}

async function aesKey(raw, usage) {
  return globalThis.crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, [usage]);
}

/** Strict structural check of a key-file object; `null` if it is not one.  Needs no password. */
function parse(obj) {
  if (!hasExactKeys(obj, FIELDS)) return null;
  if (obj.version !== FORMAT_VERSION || obj.kdf !== KDF_NAME || obj.cipher !== CIPHER_NAME) return null;
  if (!isValidN(obj.n) || obj.r !== SCRYPT_R || obj.p !== SCRYPT_P) return null;
  if (!isValidKind(obj.kind) || !isValidPublic(obj.public)) return null;
  if (typeof obj.ct !== 'string' || obj.ct.length > 2 * (MAX_SECRET_BYTES + TAG_BYTES)) return null;
  let salt;
  let nonce;
  let ciphertext;
  try {
    salt = fromHex(obj.salt, SALT_BYTES);
    nonce = fromHex(obj.nonce, NONCE_BYTES);
    ciphertext = fromHex(obj.ct);
  } catch (error) {
    if (error instanceof EncodingError) return null;
    throw error;
  }
  if (ciphertext.length <= TAG_BYTES) return null;
  return { kind: obj.kind, public: obj.public, n: obj.n, salt, nonce, ciphertext };
}

/** True iff `obj` has the form of a version-1 key file.  Says nothing about its password. */
export function isKeyFileObject(obj) {
  return parse(obj) !== null;
}

/**
 * Encrypt `secret` (1 to 16384 bytes) under `password`; resolves to the
 * key-file object.  `kind` is 1 to 64 printable ASCII characters and
 * `public` a label of at most 1024 characters (normally the public key in
 * hex); both are stored in the clear and authenticated.
 */
export async function encryptKey(secret, password, options = {}) {
  const { kind, public: publicLabel = '', scryptN = DEFAULT_SCRYPT_N, onProgress = null } = options ?? {};
  if (!isBytes(secret) || secret.length < 1 || secret.length > MAX_SECRET_BYTES) {
    throw new CryptoError('secret must be between 1 and 16384 bytes');
  }
  if (!isValidKind(kind)) throw new CryptoError('kind must be 1 to 64 printable ASCII characters');
  if (!isValidPublic(publicLabel)) throw new CryptoError('public must be a string of at most 1024 characters');
  if (!isValidN(scryptN)) throw new CryptoError('scrypt n must be a power of two in [2**10, 2**20]');
  const pw = passwordBytes(password);
  const salt = randomBytes(SALT_BYTES);
  const nonce = randomBytes(NONCE_BYTES);
  const key = await scrypt(pw, salt, scryptN, SCRYPT_R, SCRYPT_P, SCRYPT_DKLEN, onProgress);
  pw.fill(0);
  const sealed = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: aad(kind, publicLabel, scryptN, salt), tagLength: 8 * TAG_BYTES },
    await aesKey(key, 'encrypt'),
    secret,
  );
  key.fill(0);
  return {
    cipher: CIPHER_NAME,
    ct: toHex(new Uint8Array(sealed)),
    kdf: KDF_NAME,
    kind,
    n: scryptN,
    nonce: toHex(nonce),
    p: SCRYPT_P,
    public: publicLabel,
    r: SCRYPT_R,
    salt: toHex(salt),
    version: FORMAT_VERSION,
  };
}

/**
 * Resolves to `{kind, secret}`.  Rejects with CryptoError(DECRYPT_FAILED) for
 * a wrong password and for any object that is malformed or was modified (the
 * two cannot be told apart); with CryptoError(KDF_TOO_COSTLY), before any key
 * derivation, when the file's `n` is above `maxScryptN`; and for an unusable
 * password or `maxScryptN`.  After success `obj.kind` and `obj.public` are
 * authentic.
 */
export async function decryptKey(obj, password, options = {}) {
  const { maxScryptN = DEFAULT_MAX_DECRYPT_SCRYPT_N, onProgress = null } = options ?? {};
  if (!isValidN(maxScryptN)) throw new CryptoError('maxScryptN must be a power of two in [2**10, 2**20]');
  const pw = passwordBytes(password);
  const parsed = parse(obj);
  if (parsed === null) throw new CryptoError(DECRYPT_FAILED);
  if (parsed.n > maxScryptN) throw new CryptoError(KDF_TOO_COSTLY);
  const key = await scrypt(pw, parsed.salt, parsed.n, SCRYPT_R, SCRYPT_P, SCRYPT_DKLEN, onProgress);
  pw.fill(0);
  let opened;
  try {
    opened = await globalThis.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: parsed.nonce,
        additionalData: aad(parsed.kind, parsed.public, parsed.n, parsed.salt),
        tagLength: 8 * TAG_BYTES,
      },
      await aesKey(key, 'decrypt'),
      parsed.ciphertext,
    );
  } catch (error) {
    throw new CryptoError(DECRYPT_FAILED); // Web Crypto says only "operation failed"
  } finally {
    key.fill(0);
  }
  return { kind: parsed.kind, secret: new Uint8Array(opened) };
}

/** The bytes of a key file: the canonical JSON of a well-formed key-file object. */
export function encodeKeyFile(obj) {
  if (parse(obj) === null) throw new CryptoError('not a key file object');
  return canonicalBytes(obj);
}

/**
 * The key-file object in `data` (a Uint8Array: the file's content).  Strict,
 * like `keystore.load_keyfile`: at most 64 KiB, canonical JSON, the exact
 * field set.  Throws CryptoError.  The result is not authenticated until
 * `decryptKey` succeeds on it.
 */
export function decodeKeyFile(data) {
  if (!isBytes(data)) throw new CryptoError('a key file is bytes');
  if (data.length > MAX_KEYFILE_BYTES) throw new CryptoError('key file is too large');
  let obj;
  try {
    obj = canonicalLoads(data, MAX_KEYFILE_BYTES);
  } catch (error) {
    if (error instanceof EncodingError) throw new CryptoError('key file is not canonical JSON');
    throw error;
  }
  if (parse(obj) === null) throw new CryptoError('not a well-formed key file');
  return obj;
}

// -- the voter's key -----------------------------------------------------------------------

/**
 * A voter's secret key, a scalar in [1, N-1] (the port of
 * medivote.protocol.voter.VoterKey).  The secret is a private field: use the
 * methods; nothing hands it out except `encrypt`, encrypted.
 */
export class VoterKey {
  #secret;

  /** Throws CryptoError unless `secret` is a BigInt in [1, N-1]. */
  constructor(secret) {
    this.#secret = checkSecret(secret);
    /** The public key `secret * G`: what goes on the voter roll. */
    this.publicKey = baseMul(secret);
    Object.freeze(this);
  }

  /** A fresh key from the platform's random number generator. */
  static generate() {
    return new VoterKey(randomScalar());
  }

  get publicHex() {
    return this.publicKey.toHex();
  }

  toString() {
    return `VoterKey(public=${this.publicHex})`;
  }

  toJSON() {
    return { public: this.publicHex }; // never the secret
  }

  /** The roll entry for this key: the public key and a proof of possession bound to the election. */
  registration(electionId) {
    return new RollEntry(this.publicKey, provePossession(this.#secret, checkElectionId(electionId)));
  }

  /** The registration as one line of canonical JSON, to send to the registrar. */
  registrationLine(electionId) {
    return new TextDecoder().decode(canonicalBytes(this.registration(electionId).toObj()));
  }

  /** This key's nullifier in the election: the key image of its ballot (the voter's receipt). */
  keyImage(electionId) {
    return lsag.keyImage(this.#secret, checkElectionId(electionId));
  }

  /**
   * Cast `ranking` in the ballot mode the election uses (the port of
   * `voter.cast_ballot`).  Rejects with ValidationError for whatever the
   * mode's cast function refuses.
   */
  async castBallot(config, electionKey, rings, ranking) {
    if (!(config instanceof ElectionConfig)) throw new ValidationError('not an election definition');
    config.validate();
    if (config.ballotMode === MODE_ENCRYPTED_RANKING) {
      return castRankedBallot(config, electionKey, rings, this.#secret, ranking);
    }
    if (config.ballotMode === MODE_PAIRWISE) {
      return castPairwiseBallot(config, electionKey, rings, this.#secret, ranking);
    }
    throw new ValidationError('unknown ballot mode'); // unreachable for a valid definition
  }

  /**
   * The bytes of this key's file, encrypted under `password`.
   * `options.scryptN` (default 2**15) and `options.onProgress(fraction)`.
   */
  async encrypt(password, options = {}) {
    const secret = scalarToBytes(this.#secret);
    try {
      const obj = await encryptKey(secret, password, { ...(options ?? {}), kind: KEY_KIND, public: this.publicHex });
      return encodeKeyFile(obj);
    } finally {
      secret.fill(0);
    }
  }

  /**
   * Read a key file (`data`: its bytes).  Rejects with CryptoError for a
   * malformed file, a wrong password or a modified file (the last two cannot
   * be told apart), for a key file of another kind, and for a file whose
   * public label does not belong to the secret inside it.
   */
  static async decrypt(data, password, options = {}) {
    const obj = decodeKeyFile(data);
    const { kind, secret } = await decryptKey(obj, password, options);
    // kind and public are authentic from here on.
    if (kind !== KEY_KIND) throw new CryptoError('the key file does not hold a voter key');
    let key;
    try {
      key = new VoterKey(scalarFromBytes(secret));
    } catch (error) {
      if (error instanceof CryptoError) throw new CryptoError('the key file does not hold a valid voter key');
      throw error;
    } finally {
      secret.fill(0);
    }
    if (obj.public !== key.publicHex) {
      throw new CryptoError("the key file's public key does not match its secret key");
    }
    return key;
  }
}

/** The public key a key file claims, without the password (not authenticated), or null. */
export function claimedPublicKey(data) {
  try {
    return Point.fromHex(decodeKeyFile(data).public);
  } catch (error) {
    if (error instanceof CryptoError || error instanceof EncodingError) return null;
    throw error;
  }
}
