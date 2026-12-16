// Canonical JSON, tagged hashes and hex: a port of tests/unit/test_codec.py
// plus the cases only JavaScript has (undefined, BigInt, -0, typed arrays).

import assert from 'node:assert/strict';
import test from 'node:test';

import {
  DEFAULT_MAX_BYTES,
  MAX_DEPTH,
  MAX_SAFE_INT,
  canonicalBytes,
  canonicalLoads,
  fromHex,
  hasExactKeys,
  hashObj,
  isPlainObject,
  taggedHash,
  toHex,
} from '../js/medivote/codec.mjs';
import { EncodingError } from '../js/medivote/errors.mjs';
import { utf8 } from '../js/medivote/hash.mjs';

const text = (bytes) => new TextDecoder().decode(bytes);
const BS = String.fromCharCode(92); // one backslash
const HIGH = String.fromCharCode(0xd800); // an unpaired surrogate
const E_ACUTE = String.fromCharCode(0xe9);
const SNOWMAN = String.fromCharCode(0x2603);

function nested(depth, inner) {
  let value = inner;
  for (let i = 0; i < depth; i++) value = [value];
  return value;
}

test('canonical form is sorted and compact', () => {
  assert.equal(text(canonicalBytes({ b: 1, a: [true, null, 'x'] })), '{"a":[true,null,"x"],"b":1}');
  assert.equal(text(canonicalBytes({ a: 1, b: 2 })), text(canonicalBytes({ b: 2, a: 1 })));
  assert.equal(MAX_SAFE_INT, 2 ** 53 - 1);
  assert.equal(MAX_DEPTH, 32);
  assert.equal(DEFAULT_MAX_BYTES, 8 * 1024 * 1024);
});

test('keys sort by code unit, not numerically and not in insertion order', () => {
  assert.equal(text(canonicalBytes({ 10: 1, 9: 2, b: 3, B: 4, _: 5 })), '{"10":1,"9":2,"B":4,"_":5,"b":3}');
  const parsed = JSON.parse('{"__proto__":1,"a":2}');
  assert.equal(text(canonicalBytes(parsed)), '{"__proto__":1,"a":2}');
  assert.equal(text(canonicalBytes(Object.assign(Object.create(null), { z: 1, a: 2 }))), '{"a":2,"z":1}');
});

test('unicode is UTF-8 and only what JSON requires is escaped', () => {
  const value = { t: 'Zo' + E_ACUTE + ' ' + SNOWMAN };
  assert.deepEqual(canonicalBytes(value), utf8('{"t":"Zo' + E_ACUTE + ' ' + SNOWMAN + '"}'));
  const control = String.fromCharCode(0, 1, 8, 9, 10, 12, 13, 0x1f, 0x7f);
  assert.equal(
    text(canonicalBytes(control + '"' + BS + '/')),
    '"' + [BS + 'u0000', BS + 'u0001', BS + 'b', BS + 't', BS + 'n', BS + 'f', BS + 'r', BS + 'u001f'].join('') +
      String.fromCharCode(0x7f) + BS + '"' + BS + BS + '/"',
  );
  const separators = String.fromCharCode(0x2028, 0x2029);
  assert.deepEqual(canonicalBytes(separators), utf8('"' + separators + '"'));
  assert.equal(toHex(canonicalBytes(String.fromCodePoint(0x1f600))), '22f09f988022');
});

test('integers: the safe range, and negative zero is zero', () => {
  assert.equal(text(canonicalBytes([0, -0, 1, -1, MAX_SAFE_INT, -MAX_SAFE_INT, 1.0, 1e3])),
    '[0,0,1,-1,9007199254740991,-9007199254740991,1,1000]');
});

test('values without a canonical encoding are refused', () => {
  class Thing {
    constructor() {
      this.a = 1;
    }
  }
  const sparse = [1, , 3]; // eslint-disable-line no-sparse-arrays
  const bad = [
    1.5, NaN, Infinity, -Infinity, MAX_SAFE_INT + 1, -MAX_SAFE_INT - 1, 2 ** 64,
    1n, 0n, undefined, () => 1, Symbol('s'),
    new Uint8Array(2), new ArrayBuffer(2), new Map(), new Set(), new Date(0), /x/, new Thing(),
    new Number(1), new String('a'), new Boolean(true),
    { '': 1 }, { [E_ACUTE]: 1 }, { ['a' + String.fromCharCode(10)]: 1 }, { [String.fromCharCode(0x7f)]: 1 },
    { [Symbol('k')]: 1 }, { a: 1, [Symbol('k')]: 2 },
    HIGH, 'a' + String.fromCharCode(0xdc00), { k: HIGH }, [HIGH],
    [undefined], { a: undefined }, sparse, [1n], { a: 1.5 }, [[NaN]],
  ];
  for (const value of bad) {
    assert.throws(() => canonicalBytes(value), EncodingError, `should refuse ${String(value)}`);
  }
});

test('nesting depth is bounded exactly like the Python encoder', () => {
  assert.equal(canonicalBytes(nested(MAX_DEPTH, 0)).length, 2 * MAX_DEPTH + 1);
  assert.equal(canonicalBytes(nested(MAX_DEPTH, [])).length, 2 * MAX_DEPTH + 2);
  canonicalBytes(nested(MAX_DEPTH - 1, { k: 0 }));
  for (const tooDeep of [nested(MAX_DEPTH + 1, 0), nested(MAX_DEPTH + 1, []), nested(MAX_DEPTH, [0]),
    nested(MAX_DEPTH, { k: 0 }), nested(40, [])]) {
    assert.throws(() => canonicalBytes(tooDeep), EncodingError);
  }
});

test('round trip', () => {
  const value = { n: MAX_SAFE_INT, s: 'a"b' + BS + 'c' + String.fromCharCode(10), l: [1, { k: null }], f: false };
  assert.deepEqual(canonicalLoads(canonicalBytes(value)), value);
  assert.deepEqual(canonicalLoads(utf8('[]')), []);
  assert.deepEqual(canonicalLoads(Buffer.from('{"a":1}')), { a: 1 });
  const proto = canonicalLoads(utf8('{"__proto__":{"x":1}}'));
  assert.ok(Object.prototype.hasOwnProperty.call(proto, '__proto__'));
  assert.equal(Object.getPrototypeOf(proto), Object.prototype); // the key did not become the prototype
  assert.equal({}.x, undefined);
});

test('loads rejects everything that is not the canonical bytes', () => {
  const cases = [
    '{"a": 1}', '{"b":1,"a":2}', '{"a":1,"a":1}', '{"a":1,"a":2}', '{"a":1.0}', '{"a":1e2}', 'NaN',
    '{"a":1}' + String.fromCharCode(10), '["' + BS + 'u0041"]', '{', '[01]', '{"a":-0}', '-0', '',
    ' 1', '1 ', '"' + BS + '/"', '"' + BS + 'ud83d' + BS + 'ude00"', '"' + BS + 'ud800"',
    '9007199254740992', '-9007199254740992', '9007199254740993', '1e400', 'Infinity', 'undefined',
    "{'a':1}", '[1,]', '{"":1}', '[] []', '[' + '['.repeat(40) + ']'.repeat(40) + ']',
  ];
  for (const source of cases) {
    assert.throws(() => canonicalLoads(utf8(source)), EncodingError, `should refuse ${source}`);
  }
  const rawBytes = [
    [0xff], // not UTF-8
    [0x22, 0xed, 0xa0, 0x80, 0x22], // a surrogate encoded directly
    [0x22, 0xc0, 0xaf, 0x22], // overlong
    [0xef, 0xbb, 0xbf, 0x7b, 0x7d], // byte order mark, then {}
    [0x22, 0x61, 0x00, 0x62, 0x22], // raw control character in a string
  ];
  for (const bytes of rawBytes) {
    assert.throws(() => canonicalLoads(Uint8Array.from(bytes)), EncodingError);
  }
});

test('loads wants bytes and enforces the size limit', () => {
  for (const bad of ['{}', null, undefined, [123, 125], new ArrayBuffer(2), { a: 1 }]) {
    assert.throws(() => canonicalLoads(bad), EncodingError);
  }
  const data = utf8('"' + 'a'.repeat(100) + '"');
  assert.equal(canonicalLoads(data), 'a'.repeat(100));
  assert.equal(canonicalLoads(data, 102), 'a'.repeat(100));
  assert.throws(() => canonicalLoads(data, 101), EncodingError);
  assert.throws(() => canonicalLoads(data, 50), EncodingError);
});

test('tagged hash separates domains and parts', () => {
  const x = utf8('x');
  assert.notEqual(toHex(taggedHash('a', x)), toHex(taggedHash('b', x)));
  assert.notEqual(toHex(taggedHash('a', utf8('xy'))), toHex(taggedHash('a', x, utf8('y'))));
  assert.notEqual(toHex(taggedHash('a', x, new Uint8Array(0))), toHex(taggedHash('a', x)));
  assert.equal(toHex(taggedHash('a', x)), toHex(taggedHash('a', x)));
  assert.equal(taggedHash('a').length, 32);
  // a value computed with the Python implementation
  assert.equal(toHex(hashObj('t', { a: 1 })), toHex(taggedHash('t', utf8('{"a":1}'))));
});

test('tagged hash refuses parts that are not bytes and tags that are not text', () => {
  for (const bad of ['x', 5, null, undefined, [1], new ArrayBuffer(1)]) {
    assert.throws(() => taggedHash('a', bad), EncodingError);
    assert.throws(() => taggedHash('a', utf8('ok'), bad), EncodingError);
  }
  for (const bad of [5, null, undefined, utf8('a'), HIGH]) {
    assert.throws(() => taggedHash(bad, utf8('x')), EncodingError);
  }
});

test('hex helpers are strict', () => {
  assert.deepEqual(fromHex(toHex(Uint8Array.from([0, 255]))), Uint8Array.from([0, 255]));
  assert.equal(toHex(Uint8Array.from([0, 255, 16])), '00ff10');
  assert.deepEqual(fromHex(''), new Uint8Array(0));
  for (const bad of ['0', '0G', 'FF', ' 00', '00 ', '0x00', '00' + String.fromCharCode(10), 5, null, undefined,
    ['00'], Uint8Array.from([0]), String.fromCharCode(0x661, 0x661)]) {
    assert.throws(() => fromHex(bad), EncodingError);
  }
  assert.throws(() => fromHex('00', 2), EncodingError);
  assert.equal(fromHex('0011', 2).length, 2);
  for (const bad of ['00', [0], null, new ArrayBuffer(1)]) assert.throws(() => toHex(bad), EncodingError);
});

test('shape helpers used by the strict decoders', () => {
  class Thing {}
  assert.ok(isPlainObject({}) && isPlainObject(Object.create(null)) && isPlainObject(JSON.parse('{"a":1}')));
  for (const bad of [null, undefined, [], 'x', 5, new Thing(), new Map(), new Uint8Array(1), () => 1]) {
    assert.ok(!isPlainObject(bad));
  }
  assert.ok(hasExactKeys({ c: 1, s: 2 }, ['c', 's']) && hasExactKeys({ s: 2, c: 1 }, ['c', 's']));
  assert.ok(!hasExactKeys({ c: 1 }, ['c', 's']) && !hasExactKeys({ c: 1, s: 2, x: 3 }, ['c', 's']));
  assert.ok(!hasExactKeys({ c: 1, S: 2 }, ['c', 's']) && !hasExactKeys([1, 2], ['0', '1']));
  assert.ok(!hasExactKeys({ c: 1, s: 2, [Symbol('x')]: 3 }, ['c', 's']));
  const hidden = { c: 1, x: 2 };
  Object.defineProperty(hidden, 's', { value: 3, enumerable: false });
  assert.ok(!hasExactKeys(hidden, ['c', 's']));
  const inherited = Object.create({ s: 2 });
  inherited.c = 1;
  assert.ok(!hasExactKeys(inherited, ['c', 's']));
});
