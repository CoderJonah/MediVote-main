// The synchronous SHA-256 / SHA-512 against Web Crypto and against Node's own
// implementation (OpenSSL), plus the byte helpers.

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';

import { EncodingError } from '../js/medivote/errors.mjs';
import { bytesEqual, concatBytes, isBytes, isWellFormed, sha256, sha512, utf8 } from '../js/medivote/hash.mjs';
import { toHex } from './helpers.mjs';

/** Reproducible filler bytes; nothing here needs to be unpredictable. */
function pattern(length, seed = 1) {
  const out = new Uint8Array(length);
  let state = seed >>> 0;
  for (let i = 0; i < length; i++) {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    out[i] = state >>> 24;
  }
  return out;
}

test('known answers from FIPS 180-4', () => {
  assert.equal(toHex(sha256(utf8(''))), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(toHex(sha256(utf8('abc'))), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(
    toHex(sha256(utf8('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'))),
    '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
  );
  assert.equal(
    toHex(sha512(utf8(''))),
    'cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce' +
      '47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e',
  );
  assert.equal(
    toHex(sha512(utf8('abc'))),
    'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a' +
      '2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
  );
});

test('sha256 and sha512 agree with Web Crypto for every length around the block boundaries', async () => {
  for (let length = 0; length <= 300; length++) {
    const data = pattern(length, length + 1);
    const expected256 = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', data));
    const expected512 = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-512', data));
    assert.equal(toHex(sha256(data)), toHex(expected256), `sha256 of ${length} bytes`);
    assert.equal(toHex(sha512(data)), toHex(expected512), `sha512 of ${length} bytes`);
  }
});

test('sha256 and sha512 agree with OpenSSL on longer and extreme inputs', () => {
  const inputs = [
    pattern(1000, 7),
    pattern(4096, 8),
    pattern(65536 + 17, 9),
    new Uint8Array(1 << 20), // a megabyte of zeros
    new Uint8Array(257).fill(0xff),
    new Uint8Array(128).fill(0x80),
  ];
  for (const data of inputs) {
    assert.equal(toHex(sha256(data)), createHash('sha256').update(data).digest('hex'));
    assert.equal(toHex(sha512(data)), createHash('sha512').update(data).digest('hex'));
  }
});

test('hashing does not modify its input and accepts a view into a larger buffer', () => {
  const backing = pattern(200, 3);
  const before = toHex(backing);
  const view = backing.subarray(50, 150);
  assert.equal(toHex(sha256(view)), createHash('sha256').update(view).digest('hex'));
  assert.equal(toHex(sha512(view)), createHash('sha512').update(view).digest('hex'));
  assert.equal(toHex(backing), before);
  const buffer = Buffer.from('abc'); // Node's Buffer is a Uint8Array
  assert.equal(toHex(sha256(buffer)), toHex(sha256(utf8('abc'))));
});

test('hashing refuses anything that is not bytes', () => {
  const notBytes = ['abc', [1, 2, 3], null, undefined, 5, new ArrayBuffer(4), new Uint16Array(2),
    new DataView(new ArrayBuffer(2))];
  for (const bad of notBytes) {
    assert.throws(() => sha256(bad), EncodingError);
    assert.throws(() => sha512(bad), EncodingError);
  }
});

test('byte helpers', () => {
  assert.ok(isBytes(new Uint8Array(1)) && isBytes(Buffer.alloc(1)));
  for (const bad of [null, 'a', [1], new ArrayBuffer(1), new Uint16Array(1)]) assert.ok(!isBytes(bad));
  assert.equal(toHex(concatBytes()), '');
  assert.equal(toHex(concatBytes(utf8('a'), new Uint8Array(0), utf8('bc'))), '616263');
  assert.throws(() => concatBytes(utf8('a'), 'b'), EncodingError);
  assert.ok(bytesEqual(utf8('ab'), utf8('ab')) && bytesEqual(new Uint8Array(0), new Uint8Array(0)));
  assert.ok(!bytesEqual(utf8('ab'), utf8('ac')) && !bytesEqual(utf8('ab'), utf8('abc')));
  assert.ok(!bytesEqual(utf8('ab'), 'ab') && !bytesEqual(null, null));
});

test('utf8 is strict about unpaired surrogates', () => {
  const high = String.fromCharCode(0xd800);
  const low = String.fromCharCode(0xdc00);
  assert.equal(toHex(utf8('Zo' + String.fromCharCode(0xeb))), '5a6fc3ab');
  assert.equal(toHex(utf8(String.fromCodePoint(0x1f600))), 'f09f9880');
  assert.ok(isWellFormed('') && isWellFormed('abc') && isWellFormed(high + low));
  assert.ok(isWellFormed('a' + high + low + 'b'));
  for (const bad of [high, low, low + high, 'a' + high, high + 'a', 'a' + low + 'b', high + high + low]) {
    assert.ok(!isWellFormed(bad));
    assert.throws(() => utf8(bad), EncodingError);
  }
  for (const bad of [5, null, undefined, new Uint8Array(1)]) assert.throws(() => utf8(bad), EncodingError);
});
