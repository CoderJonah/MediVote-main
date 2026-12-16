// Shared by the test files.  Not a test itself.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { fromHex, toHex } from '../js/medivote/codec.mjs';
import { CryptoError } from '../js/medivote/errors.mjs';
import { G, N, baseMul, hashToScalar } from '../js/medivote/group.mjs';
import { utf8 } from '../js/medivote/hash.mjs';

export { fromHex, toHex, utf8 };

/** Short name for utf8(): a context or message from a string. */
export const u = utf8;

const here = dirname(fileURLToPath(import.meta.url));

/** Path of the vectors file: the committed one unless MEDIVOTE_VECTORS says otherwise. */
export function vectorsPath() {
  return process.env.MEDIVOTE_VECTORS || join(here, '..', '..', 'tests', 'vectors', 'crypto_v1.json');
}

export function loadVectors() {
  return JSON.parse(readFileSync(vectorsPath(), 'utf8'));
}

/** Four-byte big-endian encoding of a small non-negative integer. */
export function be32(value) {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value);
  return out;
}

/** Reproducible test keys, the same ones the Python ring tests use. */
export function testSecrets(count, label = 'test/ring/key') {
  return Array.from({ length: count }, (_, i) => hashToScalar(label, be32(i)));
}

export function testKeys(secrets) {
  return secrets.map((x) => baseMul(x));
}

/** `count` distinct points, cheaply: start, start + G, start + 2G, ... */
export function chain(count, start) {
  const points = [start];
  while (points.length < count) points.push(points[points.length - 1].add(G));
  return points;
}

export function assertPointEqual(actual, expected, message) {
  assert.ok(actual.equals(expected), message ?? `expected ${expected}, got ${actual}`);
}

/** Assert that `fn` throws a CryptoError (or the given subclass). */
export function throwsCrypto(fn, type = CryptoError) {
  assert.throws(fn, (error) => {
    assert.ok(error instanceof type, `expected ${type.name}, got ${error?.constructor?.name}: ${error?.message}`);
    return true;
  });
}

/** Assert that the promise returned by `fn` rejects with a CryptoError (or subclass). */
export async function rejectsCrypto(fn, type = CryptoError) {
  await assert.rejects(fn, (error) => {
    assert.ok(error instanceof type, `expected ${type.name}, got ${error?.constructor?.name}: ${error?.message}`);
    return true;
  });
}

/** A copy of `items` with the element at `index` replaced. */
export function replaceAt(items, index, value) {
  const out = Array.from(items);
  out[index < 0 ? out.length + index : index] = value;
  return out;
}

/**
 * Run `fn` while crypto.getRandomValues is replaced by `fill` (a function that
 * fills the given array).  Returns what `fn` returns; always restores.
 */
export function withRandom(fill, fn) {
  const cryptoObject = globalThis.crypto;
  const original = Object.getOwnPropertyDescriptor(cryptoObject, 'getRandomValues');
  Object.defineProperty(cryptoObject, 'getRandomValues', {
    configurable: true,
    writable: true,
    value: (array) => {
      fill(array);
      return array;
    },
  });
  const restore = () => {
    if (original) Object.defineProperty(cryptoObject, 'getRandomValues', original);
    else delete cryptoObject.getRandomValues;
  };
  let result;
  try {
    result = fn();
  } catch (error) {
    restore();
    throw error;
  }
  if (result && typeof result.then === 'function') return result.finally(restore);
  restore();
  return result;
}

/** A getRandomValues replacement that always writes the same byte. */
export const stuck = (byte) => (array) => array.fill(byte);

export { N };
