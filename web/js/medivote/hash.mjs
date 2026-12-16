// Synchronous SHA-256 and SHA-512, and small byte helpers.
//
// Why this module exists: Web Crypto only offers asynchronous digests
// (`crypto.subtle.digest` returns a promise) and a browser has no synchronous
// hash at all.  Hash-to-point, every Fiat-Shamir challenge, nonce derivation
// and the ring signature walk hash once per step, in the middle of
// synchronous arithmetic; with an asynchronous hash every proof function,
// and everything that calls one, would have to become async and could be
// interleaved with other code between steps.  A synchronous hash keeps them
// simple and lets them be ported line for line from the Python reference.
// The two functions here are plain FIPS 180-4 and are checked against Web
// Crypto and against Node's own implementation in web/tests/hash.test.mjs,
// and, in web/tests/review_traps.test.mjs, against node:crypto for every
// length from 0 to 300 bytes, around later block boundaries and on
// multi-megabyte input.  Not checked by any test: inputs of 512 MiB or more,
// where the bit length no longer fits in 32 bits (the code handles the high
// word, see `padded`, but no test allocates that much).
//
// The round constants are not typed in: they are derived when the module
// loads, as the standard defines them (fractional parts of the square and
// cube roots of the first primes), with exact integer arithmetic.  A wrong
// constant is therefore impossible to introduce by a typing mistake.
//
// Timing: the running time depends on the *length* of the input, like every
// hash function.  The code itself branches on no data, but that is all that
// can be said: JavaScript makes no promise about timing, and nothing here
// should be described as constant time.

import { EncodingError } from './errors.mjs';

// -- byte helpers -------------------------------------------------------------

// The getter behind `%TypedArray%.prototype[Symbol.toStringTag]`, taken once
// when the module loads.  It reads the internal type name of a typed array
// and answers `undefined` for anything else, whatever that thing inherits
// from or claims about itself.
const TYPED_ARRAY_NAME = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype),
  Symbol.toStringTag,
).get;

/**
 * True for a real Uint8Array (which includes Node's Buffer).
 *
 * `value instanceof Uint8Array` is not enough: `Object.create(Uint8Array
 * .prototype)` passes it and then throws a TypeError the moment its length is
 * read, and a Proxy can pass it too.  This asks the engine instead, so only an
 * object that really is a byte view over a buffer gets through.  (Code running
 * in the same page can still redefine properties of a real array; nothing in
 * a library can defend against that.)
 */
export function isBytes(value) {
  return ArrayBuffer.isView(value) && TYPED_ARRAY_NAME.call(value) === 'Uint8Array';
}

/** Concatenate byte arrays into one new Uint8Array. */
export function concatBytes(...parts) {
  let total = 0;
  for (const part of parts) {
    if (!isBytes(part)) throw new EncodingError('can only concatenate bytes');
    total += part.length;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

/** True iff both are byte arrays with the same content. */
export function bytesEqual(a, b) {
  if (!isBytes(a) || !isBytes(b) || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** True iff the string has no unpaired surrogate (it has a UTF-8 encoding). */
export function isWellFormed(text) {
  if (typeof text !== 'string') return false;
  for (let i = 0; i < text.length; i++) {
    const unit = text.charCodeAt(i);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = i + 1 < text.length ? text.charCodeAt(i + 1) : 0;
      if (next < 0xdc00 || next > 0xdfff) return false;
      i++;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return false;
    }
  }
  return true;
}

const ENCODER = new TextEncoder();

/**
 * Strict UTF-8 encoding of a string.  Unlike a bare TextEncoder this refuses
 * a string with an unpaired surrogate instead of silently replacing it.
 */
export function utf8(text) {
  if (typeof text !== 'string') throw new EncodingError('text must be a string');
  if (!isWellFormed(text)) throw new EncodingError('string is not valid Unicode');
  return ENCODER.encode(text);
}

// -- constants, derived as FIPS 180-4 defines them -----------------------------

function firstPrimes(count) {
  const primes = [];
  for (let candidate = 2; primes.length < count; candidate++) {
    if (primes.every((p) => candidate % p !== 0)) primes.push(candidate);
  }
  return primes;
}

/** floor(n ** (1/k)) for a non-negative BigInt, by Newton's method from above. */
function integerRoot(n, k) {
  if (n < 2n) return n;
  const kk = BigInt(k);
  let x = 1n << BigInt(Math.ceil(n.toString(2).length / k));
  for (;;) {
    const y = ((kk - 1n) * x + n / x ** (kk - 1n)) / kk;
    if (y >= x) return x;
    x = y;
  }
}

const PRIMES = firstPrimes(80);
const MASK32 = 0xffffffffn;

// SHA-256: 32 fractional bits of the square roots of the first 8 primes and
// of the cube roots of the first 64.
const IV256 = Int32Array.from(PRIMES.slice(0, 8), (p) =>
  Number(integerRoot(BigInt(p) << 64n, 2) & MASK32) | 0);
const K256 = Int32Array.from(PRIMES.slice(0, 64), (p) =>
  Number(integerRoot(BigInt(p) << 96n, 3) & MASK32) | 0);

// SHA-512: 64 fractional bits, kept as separate high and low 32-bit halves.
const IV512 = PRIMES.slice(0, 8).map((p) => integerRoot(BigInt(p) << 128n, 2));
const K512 = PRIMES.map((p) => integerRoot(BigInt(p) << 192n, 3));
const high = (v) => Number((v >> 32n) & MASK32) | 0;
const low = (v) => Number(v & MASK32) | 0;
const IV512H = Int32Array.from(IV512, high);
const IV512L = Int32Array.from(IV512, low);
const K512H = Int32Array.from(K512, high);
const K512L = Int32Array.from(K512, low);

const TWO32 = 4294967296;

/** Merkle-Damgard padding: 0x80, zeros, then the bit length, big endian. */
function padded(data, blockBytes, lengthBytes) {
  const total = Math.ceil((data.length + 1 + lengthBytes) / blockBytes) * blockBytes;
  const buffer = new Uint8Array(total);
  buffer.set(data);
  buffer[data.length] = 0x80;
  const view = new DataView(buffer.buffer);
  // A Uint8Array is far shorter than 2**53 bytes, so the bit length fits in
  // the last 8 bytes; the bytes before them stay zero.
  view.setUint32(total - 8, Math.floor(data.length / 0x20000000));
  view.setUint32(total - 4, (data.length * 8) % TWO32);
  return view;
}

// -- SHA-256 --------------------------------------------------------------------

/** SHA-256 of a Uint8Array, as a new 32-byte Uint8Array. */
export function sha256(data) {
  if (!isBytes(data)) throw new EncodingError('sha256 input must be bytes');
  const view = padded(data, 64, 8);
  const state = Int32Array.from(IV256);
  const w = new Int32Array(64);
  for (let offset = 0; offset < view.byteLength; offset += 64) {
    for (let t = 0; t < 16; t++) w[t] = view.getInt32(offset + 4 * t);
    for (let t = 16; t < 64; t++) {
      const x = w[t - 15];
      const y = w[t - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[t] = (w[t - 16] + s0 + w[t - 7] + s1) | 0;
    }
    let [a, b, c, d, e, f, g, h] = state;
    for (let t = 0; t < 64; t++) {
      const s1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + s1 + ch + K256[t] + w[t]) | 0;
      const s0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (s0 + maj) | 0;
      h = g;
      g = f;
      f = e;
      e = (d + t1) | 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) | 0;
    }
    state[0] += a;
    state[1] += b;
    state[2] += c;
    state[3] += d;
    state[4] += e;
    state[5] += f;
    state[6] += g;
    state[7] += h;
  }
  const out = new Uint8Array(32);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) outView.setInt32(4 * i, state[i]);
  return out;
}

// -- SHA-512 --------------------------------------------------------------------

/**
 * SHA-512 of a Uint8Array, as a new 64-byte Uint8Array.
 *
 * Every 64-bit word is a pair of 32-bit halves (`xh`, `xl`).  A rotation by
 * more than 32 bits is a rotation by `n - 32` of the swapped halves.  Low
 * halves are added as unsigned numbers (the sum of five stays far below
 * 2**53) and the carry is the part above 2**32.
 */
export function sha512(data) {
  if (!isBytes(data)) throw new EncodingError('sha512 input must be bytes');
  const view = padded(data, 128, 16);
  const sh = Int32Array.from(IV512H);
  const sl = Int32Array.from(IV512L);
  const wh = new Int32Array(80);
  const wl = new Int32Array(80);
  for (let offset = 0; offset < view.byteLength; offset += 128) {
    for (let t = 0; t < 16; t++) {
      wh[t] = view.getInt32(offset + 8 * t);
      wl[t] = view.getInt32(offset + 8 * t + 4);
    }
    for (let t = 16; t < 80; t++) {
      const xh = wh[t - 15];
      const xl = wl[t - 15];
      // rotr 1 ^ rotr 8 ^ shr 7
      const s0h = ((xh >>> 1) | (xl << 31)) ^ ((xh >>> 8) | (xl << 24)) ^ (xh >>> 7);
      const s0l = ((xl >>> 1) | (xh << 31)) ^ ((xl >>> 8) | (xh << 24)) ^ ((xl >>> 7) | (xh << 25));
      const yh = wh[t - 2];
      const yl = wl[t - 2];
      // rotr 19 ^ rotr 61 ^ shr 6
      const s1h = ((yh >>> 19) | (yl << 13)) ^ ((yl >>> 29) | (yh << 3)) ^ (yh >>> 6);
      const s1l = ((yl >>> 19) | (yh << 13)) ^ ((yh >>> 29) | (yl << 3)) ^ ((yl >>> 6) | (yh << 26));
      const lo = (wl[t - 16] >>> 0) + (s0l >>> 0) + (wl[t - 7] >>> 0) + (s1l >>> 0);
      wl[t] = lo | 0;
      wh[t] = (wh[t - 16] + s0h + wh[t - 7] + s1h + Math.floor(lo / TWO32)) | 0;
    }
    let ah = sh[0], al = sl[0], bh = sh[1], bl = sl[1], ch = sh[2], cl = sl[2], dh = sh[3], dl = sl[3];
    let eh = sh[4], el = sl[4], fh = sh[5], fl = sl[5], gh = sh[6], gl = sl[6], hh = sh[7], hl = sl[7];
    for (let t = 0; t < 80; t++) {
      // Sigma1(e) = rotr 14 ^ rotr 18 ^ rotr 41
      const e1h = ((eh >>> 14) | (el << 18)) ^ ((eh >>> 18) | (el << 14)) ^ ((el >>> 9) | (eh << 23));
      const e1l = ((el >>> 14) | (eh << 18)) ^ ((el >>> 18) | (eh << 14)) ^ ((eh >>> 9) | (el << 23));
      const chh = (eh & fh) ^ (~eh & gh);
      const chl = (el & fl) ^ (~el & gl);
      const t1lo = (hl >>> 0) + (e1l >>> 0) + (chl >>> 0) + (K512L[t] >>> 0) + (wl[t] >>> 0);
      const t1l = t1lo | 0;
      const t1h = (hh + e1h + chh + K512H[t] + wh[t] + Math.floor(t1lo / TWO32)) | 0;
      // Sigma0(a) = rotr 28 ^ rotr 34 ^ rotr 39
      const a0h = ((ah >>> 28) | (al << 4)) ^ ((al >>> 2) | (ah << 30)) ^ ((al >>> 7) | (ah << 25));
      const a0l = ((al >>> 28) | (ah << 4)) ^ ((ah >>> 2) | (al << 30)) ^ ((ah >>> 7) | (al << 25));
      const majh = (ah & bh) ^ (ah & ch) ^ (bh & ch);
      const majl = (al & bl) ^ (al & cl) ^ (bl & cl);
      const t2lo = (a0l >>> 0) + (majl >>> 0);
      const t2l = t2lo | 0;
      const t2h = (a0h + majh + Math.floor(t2lo / TWO32)) | 0;
      hh = gh;
      hl = gl;
      gh = fh;
      gl = fl;
      fh = eh;
      fl = el;
      const elo = (dl >>> 0) + (t1l >>> 0);
      el = elo | 0;
      eh = (dh + t1h + Math.floor(elo / TWO32)) | 0;
      dh = ch;
      dl = cl;
      ch = bh;
      cl = bl;
      bh = ah;
      bl = al;
      const alo = (t1l >>> 0) + (t2l >>> 0);
      al = alo | 0;
      ah = (t1h + t2h + Math.floor(alo / TWO32)) | 0;
    }
    const wordsH = [ah, bh, ch, dh, eh, fh, gh, hh];
    const wordsL = [al, bl, cl, dl, el, fl, gl, hl];
    for (let i = 0; i < 8; i++) {
      const lo = (sl[i] >>> 0) + (wordsL[i] >>> 0);
      sl[i] = lo | 0;
      sh[i] = (sh[i] + wordsH[i] + Math.floor(lo / TWO32)) | 0;
    }
  }
  const out = new Uint8Array(64);
  const outView = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) {
    outView.setInt32(8 * i, sh[i]);
    outView.setInt32(8 * i + 4, sl[i]);
  }
  return out;
}
