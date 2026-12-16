// The prime-order group used by every MediVote proof: secp256k1.
//
// A port of medivote/crypto/group.py on BigInt.  Group elements are `Point`
// objects, scalars are BigInt values modulo `N`.  JavaScript has no operator
// overloading, so the group law is spelled `p.add(q)`, `p.sub(q)`, `p.neg()`,
// `p.mul(k)` and `p.equals(q)`.
//
// Security notes
// --------------
// * secp256k1 has cofactor 1, so every valid curve point other than infinity
//   generates the whole group; decoding needs only an on-curve check.
// * BigInt arithmetic is **not constant time**, and nothing in this package
//   is.  How long a multiplication takes depends on the scalar: zero digits
//   are skipped, BigInt operations take longer for larger operands, the
//   modular inverse loops a value-dependent number of times, and the engine
//   allocates and collects memory as it goes.  The scalars in question are
//   the voter's secret key (every signature multiplies it into the election's
//   link base), signing nonces (enough bits of a few nonces reveal the key),
//   ballot encryption randomness (which reveals the vote) and sealed-box
//   ephemeral keys.
//   What that means on a voter's device: anything that can time these
//   operations finely and repeatedly, such as another script in the same
//   page, a hostile browser extension, or malware on the machine measuring
//   the CPU or its caches, can in principle recover those values.  A remote
//   observer who only sees when a request is sent gets one coarse sample per
//   ballot, which is far less, but it is not nothing.  Hedged nonces do not
//   help: they protect against bad randomness, not against timing.  The page
//   that votes must therefore load no third-party script and must not sign
//   or encrypt repeatedly at anyone else's request.  Fixing this properly
//   needs constant-time field arithmetic (WebAssembly or a native curve),
//   which this package does not have.  The Python reference has the same
//   limit.
// * The point at infinity is a legal in-memory value but has no wire
//   encoding: `toBytes` and `fromBytes` both refuse it.
// * Scalars are BigInt only.  A Number is never accepted as a scalar, so a
//   float, NaN or a value that lost precision can never reach the arithmetic.

import { taggedHash, toHex } from './codec.mjs';
import { CryptoError, InvalidPoint } from './errors.mjs';
import { concatBytes, isBytes, sha512, utf8 } from './hash.mjs';

// Curve y^2 = x^3 + 7 over F_P, group order N.
export const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
export const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const B = 7n;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

export const POINT_BYTES = 33;
export const SCALAR_BYTES = 32;

// -- modular arithmetic ---------------------------------------------------------

/** `a mod m` in [0, m) (the `%` operator keeps the sign of `a`). */
function mod(a, m) {
  const r = a % m;
  return r < 0n ? r + m : r;
}

/** `a ** -1 mod m` for `a` not divisible by the prime `m`. */
function invMod(a, m) {
  let r0 = m;
  let r1 = mod(a, m);
  let t0 = 0n;
  let t1 = 1n;
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [t0, t1] = [t1, t0 - q * t1];
  }
  if (r0 !== 1n) throw new CryptoError('value has no inverse');
  return mod(t0, m);
}

function powMod(base, exponent, m) {
  let result = 1n;
  let b = mod(base, m);
  let e = exponent;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return result;
}

const SQRT_EXPONENT = (P + 1n) / 4n;

function bytesToBigInt(data) {
  return data.length === 0 ? 0n : BigInt('0x' + toHex(data));
}

function bigIntToBytes(value, length) {
  const hex = value.toString(16).padStart(2 * length, '0');
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
}

// -- Jacobian arithmetic on raw arrays [X, Y, Z]; `null` is infinity -------------
//
// Every coordinate is kept in [0, P).  Affine points are [x, y].

function jdouble(p) {
  if (p === null) return null;
  const x1 = p[0];
  const y1 = p[1];
  const z1 = p[2];
  if (y1 === 0n) return null;
  const a = (x1 * x1) % P;
  const b = (y1 * y1) % P;
  const c = (b * b) % P;
  const t = x1 + b;
  const d = mod(2n * (t * t - a - c), P);
  const e = (3n * a) % P;
  const x3 = mod(e * e - 2n * d, P);
  const y3 = mod(e * (d - x3) - 8n * c, P);
  const z3 = (2n * y1 * z1) % P;
  return [x3, y3, z3];
}

function jadd(p, q) {
  if (p === null) return q;
  if (q === null) return p;
  const x1 = p[0];
  const y1 = p[1];
  const z1 = p[2];
  const x2 = q[0];
  const y2 = q[1];
  const z2 = q[2];
  const z1z1 = (z1 * z1) % P;
  const z2z2 = (z2 * z2) % P;
  const u1 = (x1 * z2z2) % P;
  const u2 = (x2 * z1z1) % P;
  const s1 = (((y1 * z2) % P) * z2z2) % P;
  const s2 = (((y2 * z1) % P) * z1z1) % P;
  const h = mod(u2 - u1, P);
  const r = mod(s2 - s1, P);
  if (h === 0n) return r === 0n ? jdouble(p) : null;
  const hh = (h * h) % P;
  const hhh = (h * hh) % P;
  const v = (u1 * hh) % P;
  const x3 = mod(r * r - hhh - 2n * v, P);
  const y3 = mod(r * (v - x3) - s1 * hhh, P);
  const z3 = (((z1 * z2) % P) * h) % P;
  return [x3, y3, z3];
}

/** Add an affine point `q` (never infinity) to a Jacobian point. */
function jaddAffine(p, q) {
  if (p === null) return [q[0], q[1], 1n];
  const x1 = p[0];
  const y1 = p[1];
  const z1 = p[2];
  const x2 = q[0];
  const y2 = q[1];
  const z1z1 = (z1 * z1) % P;
  const u2 = (x2 * z1z1) % P;
  const s2 = (((y2 * z1) % P) * z1z1) % P;
  const h = mod(u2 - x1, P);
  const r = mod(s2 - y1, P);
  if (h === 0n) return r === 0n ? jdouble(p) : null;
  const hh = (h * h) % P;
  const hhh = (h * hh) % P;
  const v = (x1 * hh) % P;
  const x3 = mod(r * r - hhh - 2n * v, P);
  const y3 = mod(r * (v - x3) - y1 * hhh, P);
  const z3 = (z1 * h) % P;
  return [x3, y3, z3];
}

function toAffine(p) {
  if (p === null) return null;
  const x = p[0];
  const y = p[1];
  const zi = invMod(p[2], P);
  const zi2 = (zi * zi) % P;
  return [(x * zi2) % P, (((y * zi2) % P) * zi) % P];
}

/** Multiples 0..15 of an affine point, in Jacobian coordinates. */
function windowTable(aff) {
  const table = new Array(16).fill(null);
  table[1] = [aff[0], aff[1], 1n];
  table[2] = jdouble(table[1]);
  for (let i = 3; i < 16; i++) table[i] = jaddAffine(table[i - 1], aff);
  return table;
}

/** The 64 four-bit digits of a scalar in [0, N), most significant first. */
function nibbles(k) {
  const hex = k.toString(16).padStart(64, '0');
  const out = new Array(64);
  for (let i = 0; i < 64; i++) out[i] = parseInt(hex[i], 16);
  return out;
}

/** Straus multi-scalar multiplication with shared doublings (4-bit windows). */
function jmulti(pairs) {
  const tables = [];
  for (const pair of pairs) {
    if (pair[0] !== 0n) tables.push([nibbles(pair[0]), windowTable(pair[1])]);
  }
  if (tables.length === 0) return null;
  let acc = null;
  for (let digit = 0; digit < 64; digit++) {
    if (acc !== null) acc = jdouble(jdouble(jdouble(jdouble(acc))));
    for (const entry of tables) {
      const w = entry[0][digit];
      if (w) acc = jadd(acc, entry[1][w]);
    }
  }
  return acc;
}

let baseTable = null;

/** `table[i][w] = w * 16**i * G` in affine coordinates, built on first use. */
function getBaseTable() {
  if (baseTable === null) {
    const table = [];
    let base = [GX, GY];
    for (let i = 0; i < 64; i++) {
      const row = new Array(16).fill(null);
      row[1] = base;
      let acc = [base[0], base[1], 1n];
      for (let w = 2; w < 16; w++) {
        acc = jaddAffine(acc, base);
        row[w] = toAffine(acc);
      }
      table.push(row);
      base = toAffine(jaddAffine(acc, base));
    }
    baseTable = table;
  }
  return baseTable;
}

function jbaseMul(k) {
  const table = getBaseTable();
  const digits = nibbles(k);
  let acc = null;
  for (let i = 0; i < 64; i++) {
    const w = digits[63 - i];
    if (w) acc = jaddAffine(acc, table[i][w]);
  }
  return acc;
}

function onCurve(x, y) {
  return x >= 0n && x < P && y >= 0n && y < P && mod(y * y - x * x * x - B, P) === 0n;
}

// -- public API -----------------------------------------------------------------

// Passed to the constructor by this module only, to skip the on-curve check
// for a point the arithmetic itself produced.
const UNCHECKED = Symbol('unchecked');

/** An immutable element of the secp256k1 group (affine, or infinity). */
export class Point {
  #x;
  #y;

  /** `new Point(x, y)` checks that the point is on the curve; `new Point(null, null)` is infinity. */
  constructor(x, y, token = undefined) {
    if (token !== UNCHECKED) {
      if (x === null || y === null) {
        if (x !== null || y !== null) throw new InvalidPoint('infinity must have both coordinates null');
      } else if (typeof x !== 'bigint' || typeof y !== 'bigint' || !onCurve(x, y)) {
        throw new InvalidPoint('point is not on the curve');
      }
    }
    this.#x = x;
    this.#y = y;
    Object.freeze(this);
  }

  /** True only for a genuine Point (an object made by this class's constructor). */
  static isPoint(value) {
    return typeof value === 'object' && value !== null && #x in value;
  }

  static infinity() {
    return INFINITY;
  }

  /** Decode a 33-byte compressed point; reject anything non-canonical. */
  static fromBytes(data) {
    if (!isBytes(data) || data.length !== POINT_BYTES) {
      throw new InvalidPoint('a point is exactly 33 bytes');
    }
    const prefix = data[0];
    if (prefix !== 2 && prefix !== 3) throw new InvalidPoint('bad point prefix');
    const x = bytesToBigInt(data.subarray(1));
    if (x >= P) throw new InvalidPoint('x coordinate out of range');
    const y2 = (x * x * x + B) % P;
    let y = powMod(y2, SQRT_EXPONENT, P);
    if ((y * y) % P !== y2) throw new InvalidPoint('x is not on the curve');
    if (Number(y & 1n) !== (prefix & 1)) y = P - y;
    return new Point(x, y, UNCHECKED);
  }

  static fromHex(text) {
    if (typeof text !== 'string' || text.length !== 2 * POINT_BYTES) {
      throw new InvalidPoint('a point is 66 hex characters');
    }
    if (!/^[0-9a-f]+$/.test(text)) throw new InvalidPoint('point hex must be lowercase hex');
    const raw = new Uint8Array(POINT_BYTES);
    for (let i = 0; i < POINT_BYTES; i++) raw[i] = parseInt(text.slice(2 * i, 2 * i + 2), 16);
    return Point.fromBytes(raw);
  }

  get isInfinity() {
    return this.#x === null;
  }

  get x() {
    if (this.#x === null) throw new CryptoError('infinity has no coordinates');
    return this.#x;
  }

  get y() {
    if (this.#y === null) throw new CryptoError('infinity has no coordinates');
    return this.#y;
  }

  _aff() {
    return this.#x === null ? null : [this.#x, this.#y];
  }

  /** 33-byte compressed SEC1 encoding.  Infinity has no encoding. */
  toBytes() {
    if (this.#x === null) throw new CryptoError('the point at infinity cannot be encoded');
    const out = new Uint8Array(POINT_BYTES);
    out[0] = 2 + Number(this.#y & 1n);
    out.set(bigIntToBytes(this.#x, 32), 1);
    return out;
  }

  toHex() {
    return toHex(this.toBytes());
  }

  add(other) {
    if (!Point.isPoint(other)) throw new TypeError('can only add a Point to a Point');
    const a = this._aff();
    const b = other._aff();
    if (a === null) return other;
    if (b === null) return this;
    return pointFromAffine(toAffine(jaddAffine([a[0], a[1], 1n], b)));
  }

  neg() {
    if (this.#x === null) return this;
    return new Point(this.#x, mod(P - this.#y, P), UNCHECKED);
  }

  sub(other) {
    if (!Point.isPoint(other)) throw new TypeError('can only subtract a Point from a Point');
    return this.add(other.neg());
  }

  /** Scalar multiplication; the scalar is any BigInt and is reduced modulo N. */
  mul(scalar) {
    if (typeof scalar !== 'bigint') throw new TypeError('a point is multiplied by a BigInt');
    const k = mod(scalar, N);
    const aff = this._aff();
    if (k === 0n || aff === null) return INFINITY;
    if (aff[0] === GX && aff[1] === GY) return pointFromAffine(toAffine(jbaseMul(k)));
    return pointFromAffine(toAffine(jmulti([[k, aff]])));
  }

  equals(other) {
    return Point.isPoint(other) && this.#x === other.#x && this.#y === other.#y;
  }

  toString() {
    return this.#x === null ? 'Point(infinity)' : `Point(${this.toHex()})`;
  }
}

export const INFINITY = new Point(null, null, UNCHECKED);
export const G = new Point(GX, GY);

/** A Point from affine coordinates the arithmetic produced (`null` is infinity). */
function pointFromAffine(aff) {
  return aff === null ? INFINITY : new Point(aff[0], aff[1], UNCHECKED);
}

/** `scalar * G` using the fixed-base table. */
export function baseMul(scalar) {
  return G.mul(scalar);
}

/** Return `sum(k_i * P_i)` for an iterable of `[scalar, point]` pairs. */
export function multiMul(pairs) {
  const work = [];
  let acc = null;
  if (pairs === null || pairs === undefined || typeof pairs[Symbol.iterator] !== 'function') {
    throw new CryptoError('multiMul takes [BigInt, Point] pairs');
  }
  for (const pair of pairs) {
    if (!Array.isArray(pair) || pair.length !== 2 || typeof pair[0] !== 'bigint' || !Point.isPoint(pair[1])) {
      throw new CryptoError('multiMul takes [BigInt, Point] pairs');
    }
    const k = mod(pair[0], N);
    const aff = pair[1]._aff();
    if (k === 0n || aff === null) continue;
    if (aff[0] === GX && aff[1] === GY) acc = jadd(acc, jbaseMul(k));
    else work.push([k, aff]);
  }
  return pointFromAffine(toAffine(jadd(acc, jmulti(work))));
}

// -- scalars ------------------------------------------------------------------------

/** 32-byte big-endian encoding of a scalar already reduced modulo N. */
export function scalarToBytes(scalar) {
  if (typeof scalar !== 'bigint' || scalar < 0n || scalar >= N) {
    throw new CryptoError('scalar out of range');
  }
  return bigIntToBytes(scalar, SCALAR_BYTES);
}

/** Decode a canonical 32-byte scalar (must be below N). */
export function scalarFromBytes(data, allowZero = false) {
  if (!isBytes(data) || data.length !== SCALAR_BYTES) {
    throw new CryptoError('a scalar is exactly 32 bytes');
  }
  const value = bytesToBigInt(data);
  if (value >= N || (value === 0n && !allowZero)) throw new CryptoError('scalar out of range');
  return value;
}

export function scalarToHex(scalar) {
  return toHex(scalarToBytes(scalar));
}

export function scalarFromHex(text, allowZero = false) {
  if (typeof text !== 'string' || text.length !== 2 * SCALAR_BYTES || !/^[0-9a-f]+$/.test(text)) {
    throw new CryptoError('a scalar is 64 lowercase hex characters');
  }
  const value = BigInt('0x' + text);
  if (value >= N || (value === 0n && !allowZero)) throw new CryptoError('scalar out of range');
  return value;
}

/** Most bytes one `randomBytes` call returns (the limit of getRandomValues itself). */
export const MAX_RANDOM_BYTES = 65536;

/**
 * `length` bytes from the platform CSPRNG (crypto.getRandomValues).
 *
 * `length` must be an integer from 0 to 65536.  Anything else is refused:
 * `new Uint8Array(x)` would turn `undefined` or a string into an EMPTY array
 * (no randomness at all, silently), copy an array it was handed, or try to
 * allocate whatever size an array-like object claims.
 */
export function randomBytes(length) {
  if (!Number.isSafeInteger(length) || length < 0 || length > MAX_RANDOM_BYTES) {
    throw new CryptoError('random byte count must be an integer from 0 to 65536');
  }
  const source = globalThis.crypto;
  if (source === null || typeof source !== 'object' || typeof source.getRandomValues !== 'function') {
    // There is deliberately no fallback to a weaker source: without the
    // platform generator nothing secret can be made.
    throw new CryptoError('no secure random number generator is available');
  }
  const out = new Uint8Array(length);
  source.getRandomValues(out);
  return out;
}

/**
 * A uniformly random non-zero scalar from the platform CSPRNG.
 *
 * Rejection sampling: 32 random bytes are a uniform 256-bit number, kept only
 * if it lies in [1, N-1], so there is no modulo bias.  A draw is rejected
 * with probability below 2**-127; a generator that is rejected over and over
 * is broken, and that is reported instead of looping for ever.
 */
export function randomScalar() {
  for (let attempt = 0; attempt < 64; attempt++) {
    const value = bytesToBigInt(randomBytes(SCALAR_BYTES));
    if (value !== 0n && value < N) return value;
  }
  throw new CryptoError('the random number generator is not producing usable output');
}

export function scalarInv(scalar) {
  if (typeof scalar !== 'bigint') throw new CryptoError('a scalar is a BigInt');
  const k = mod(scalar, N);
  if (k === 0n) throw new CryptoError('zero has no inverse');
  return invMod(k, N);
}

const H2S_EXPAND = utf8('medivote/h2s/expand');

/** Hash to a scalar with negligible bias (512 bits reduced modulo N). */
export function hashToScalar(tag, ...parts) {
  // `+` would turn any value into text ("medivote/h2s/1,2,3" for bytes passed
  // by mistake, "undefined" for a missing tag) and hash that without a word.
  if (typeof tag !== 'string') throw new CryptoError('hash tag must be a string');
  const seed = taggedHash('medivote/h2s/' + tag, ...parts);
  const wide = sha512(concatBytes(H2S_EXPAND, seed));
  return bytesToBigInt(wide) % N;
}

/**
 * Hash to a group element whose discrete log nobody knows.
 *
 * Try-and-increment.  It is variable time, so it must only ever be given
 * public inputs (election identifiers, domain tags), never secrets.
 */
export function hashToPoint(tag, ...parts) {
  if (typeof tag !== 'string') throw new CryptoError('hash tag must be a string');
  const counterBytes = new Uint8Array(4);
  const view = new DataView(counterBytes.buffer);
  for (let counter = 0; ; counter++) {
    view.setUint32(0, counter);
    const digest = taggedHash('medivote/h2c/' + tag, ...parts, counterBytes);
    const x = bytesToBigInt(digest);
    if (x < P) {
      const y2 = (x * x * x + B) % P;
      let y = powMod(y2, SQRT_EXPONENT, P);
      if ((y * y) % P === y2) {
        if (y & 1n) y = P - y;
        return new Point(x, y, UNCHECKED);
      }
    }
  }
}

/** `a mod N` in [0, N) for a BigInt; shared by the proof modules. */
export function modN(a) {
  if (typeof a !== 'bigint') throw new CryptoError('a scalar is a BigInt');
  return mod(a, N);
}
