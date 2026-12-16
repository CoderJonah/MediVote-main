// Canonical encoding and domain-separated hashing.
//
// A port of medivote/codec.py.  Every hash and signature in MediVote is
// computed over bytes produced here, so this module must produce exactly the
// bytes the Python node produces for the same value.
//
// Canonical JSON rules (a deliberately small subset of JSON):
//
// * Values are plain objects, arrays, strings, safe integers, booleans or
//   null.
// * Numbers must be integers in [-(2**53-1), 2**53-1].  Larger numbers
//   (scalars, field elements) travel as fixed-width lower-case hex strings.
//   A BigInt is refused on purpose: encode it as hex.
// * Object keys are non-empty printable ASCII strings and are emitted sorted.
// * No insignificant whitespace; strings are UTF-8 and only the characters
//   JSON requires to be escaped are escaped.
// * Nesting depth is bounded.
//
// `canonicalLoads` accepts only canonical input: anything that does not
// re-encode to the identical bytes is rejected.
//
// Differences from Python that follow from the language, not from the format:
//
// * JavaScript has one number type, so `1.0` is the integer 1 here while the
//   Python encoder refuses the float 1.0.  The bytes `1.0` are refused by
//   both decoders.  Negative zero is encoded as `0`.
// * A Python tuple is an array here; `undefined`, functions, symbols, typed
//   arrays, Maps, Dates and class instances have no canonical encoding.
// * Integers are checked after JSON.parse has turned them into doubles.  That
//   is safe only because the result is re-encoded and compared with the input
//   bytes: 2**53 + 1 parses as 2**53, which is outside the safe range, and any
//   literal that rounds fails the comparison.  Nothing is ever rounded.
//
// Keys that mean something to JavaScript (reviewed, see
// web/tests/review_traps.test.mjs):
//
// * `canonicalLoads` returns what JSON.parse built.  A key such as
//   `__proto__`, `constructor` or `toString` is legal (Python accepts it too,
//   so refusing it here would split the two implementations) and arrives as
//   an OWN data property; nothing is written to Object.prototype.  Code that
//   uses a decoded object must therefore test for fields with `hasExactKeys`
//   or `Object.hasOwn`, never with `in` or a bare `obj[name]` lookup keyed by
//   untrusted text, and must copy with spread (`{...obj}`), not
//   `Object.assign({}, obj)`, which would run the `__proto__` setter.
// * In an object *literal*, `{ "__proto__": x }` sets the prototype instead of
//   adding a key: such a value encodes as `{}` (or is refused when `x` is an
//   object).  Build such objects with `Object.defineProperty` or JSON.parse.

import { EncodingError } from './errors.mjs';
import { bytesEqual, concatBytes, isBytes, isWellFormed, sha256, utf8 } from './hash.mjs';

export const MAX_SAFE_INT = Number.MAX_SAFE_INTEGER; // 2**53 - 1
export const MAX_DEPTH = 32;
export const DEFAULT_MAX_BYTES = 8 * 1024 * 1024;

// -- shape helpers shared by every strict decoder --------------------------------

/** True for an object literal or a JSON.parse result: not an array, not a class instance. */
export function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/** True iff `value` is a plain object whose own keys are exactly `keys`. */
export function hasExactKeys(value, keys) {
  if (!Array.isArray(keys) || !isPlainObject(value)) return false;
  if (Object.getOwnPropertySymbols(value).length !== 0) return false;
  const own = Object.keys(value);
  if (own.length !== keys.length) return false;
  return keys.every((key) => own.includes(key));
}

// -- canonical JSON ----------------------------------------------------------------

function isPrintableAscii(key) {
  for (let i = 0; i < key.length; i++) {
    const code = key.charCodeAt(i);
    if (code < 0x20 || code > 0x7e) return false;
  }
  return true;
}

function encodeString(text) {
  if (!isWellFormed(text)) throw new EncodingError('string is not valid Unicode');
  // For a well-formed string JSON.stringify escapes exactly what Python's
  // json.dumps(ensure_ascii=False) escapes, and in the same way: the quote,
  // the backslash, \b \f \n \r \t and \u00XX (lower case) for the other
  // control characters below U+0020.  Nothing else is escaped.
  return JSON.stringify(text);
}

function encode(value, depth, out) {
  if (depth > MAX_DEPTH) throw new EncodingError('value is nested too deeply');
  if (value === null) {
    out.push('null');
    return;
  }
  switch (typeof value) {
    case 'boolean':
      out.push(value ? 'true' : 'false');
      return;
    case 'number':
      if (!Number.isSafeInteger(value)) {
        throw new EncodingError('number is not an integer in the safe range; encode it as hex');
      }
      out.push(value === 0 ? '0' : String(value)); // also turns -0 into 0
      return;
    case 'string':
      out.push(encodeString(value));
      return;
    case 'object':
      break;
    default:
      throw new EncodingError(`type ${typeof value} has no canonical encoding`);
  }
  if (Array.isArray(value)) {
    out.push('[');
    for (let i = 0; i < value.length; i++) {
      if (i) out.push(',');
      encode(value[i], depth + 1, out);
    }
    out.push(']');
    return;
  }
  if (!isPlainObject(value)) {
    throw new EncodingError('only plain objects and arrays have a canonical encoding');
  }
  if (Object.getOwnPropertySymbols(value).length !== 0) {
    throw new EncodingError('object keys must be non-empty strings');
  }
  const keys = Object.keys(value);
  for (const key of keys) {
    if (key === '') throw new EncodingError('object keys must be non-empty strings');
    if (!isPrintableAscii(key)) throw new EncodingError('object keys must be printable ASCII');
  }
  // Keys are ASCII, so the default sort (UTF-16 code units) is the byte
  // order Python's sort_keys produces.
  keys.sort();
  out.push('{');
  for (let i = 0; i < keys.length; i++) {
    if (i) out.push(',');
    out.push(JSON.stringify(keys[i]), ':');
    encode(value[keys[i]], depth + 1, out);
  }
  out.push('}');
}

/** Return the unique canonical UTF-8 JSON encoding of `obj` as a Uint8Array. */
export function canonicalBytes(obj) {
  const out = [];
  encode(obj, 0, out);
  return utf8(out.join(''));
}

/** Decode canonical JSON, rejecting anything that is not canonical. */
export function canonicalLoads(data, maxBytes = DEFAULT_MAX_BYTES) {
  if (!isBytes(data)) throw new EncodingError('canonical data must be bytes');
  // A limit that is not a number would make the comparison below false for
  // every length (NaN, undefined-like values) and switch the bound off.
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) {
    throw new EncodingError('size limit must be a non-negative integer');
  }
  if (data.length > maxBytes) throw new EncodingError('encoded value is too large');
  let obj;
  try {
    // fatal: malformed UTF-8 is an error; ignoreBOM: a byte order mark is
    // kept in the text (and then refused by the parser), not skipped.
    const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(data);
    obj = JSON.parse(text);
  } catch (error) {
    throw new EncodingError('not valid JSON');
  }
  // JSON.parse is more lenient than the format in ways that all change the
  // bytes: whitespace, escapes, exponents, fractions, duplicate keys (the
  // last one wins), key order, -0.  Re-encoding catches every one of them.
  if (!bytesEqual(canonicalBytes(obj), data)) throw new EncodingError('encoding is not canonical');
  return obj;
}

// -- hashing -------------------------------------------------------------------------

function lengthPrefix(length) {
  const out = new Uint8Array(8);
  const view = new DataView(out.buffer);
  view.setUint32(0, Math.floor(length / 4294967296));
  view.setUint32(4, length % 4294967296);
  return out;
}

/**
 * Domain-separated SHA-256 over length-prefixed parts:
 * `SHA256(SHA256(tag) || SHA256(tag) || len(p1) || p1 || len(p2) || p2 ...)`
 * with 8-byte big-endian lengths.
 */
export function taggedHash(tag, ...parts) {
  if (typeof tag !== 'string') throw new EncodingError('hash tag must be a string');
  const tagDigest = sha256(utf8(tag));
  const pieces = [tagDigest, tagDigest];
  for (const part of parts) {
    if (!isBytes(part)) throw new EncodingError('hash parts must be bytes');
    pieces.push(lengthPrefix(part.length), part);
  }
  return sha256(concatBytes(...pieces));
}

/** Tagged hash of the canonical encoding of `obj`. */
export function hashObj(tag, obj) {
  return taggedHash(tag, canonicalBytes(obj));
}

// -- hex ---------------------------------------------------------------------------------

const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));
const LOWER_HEX = /^(?:[0-9a-f]{2})*$/;

/** Lower-case hex of a Uint8Array. */
export function toHex(data) {
  if (!isBytes(data)) throw new EncodingError('can only hex-encode bytes');
  let out = '';
  for (let i = 0; i < data.length; i++) out += HEX[data[i]];
  return out;
}

/** Decode strict lower-case hex; optionally require an exact byte length. */
export function fromHex(text, length = null) {
  if (typeof text !== 'string') throw new EncodingError('hex value must be a string');
  // Checked here, not left to the comparison below: `data.length !== "2"` is
  // true for every length, and the error message would call toString on
  // whatever it was handed.
  const sized = length !== null && length !== undefined;
  if (sized && (!Number.isSafeInteger(length) || length < 0)) {
    throw new EncodingError('expected length must be a non-negative integer');
  }
  if (!LOWER_HEX.test(text)) throw new EncodingError('not lowercase hex');
  const data = new Uint8Array(text.length / 2);
  for (let i = 0; i < data.length; i++) data[i] = parseInt(text.slice(2 * i, 2 * i + 2), 16);
  if (sized && data.length !== length) {
    throw new EncodingError(`expected ${length} bytes, got ${data.length}`);
  }
  return data;
}
