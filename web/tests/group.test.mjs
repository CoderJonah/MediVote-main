// The BigInt group is cross-checked against OpenSSL (node:crypto ECDH), the
// same oracle role `cryptography` plays in tests/unit/test_group.py.

import assert from 'node:assert/strict';
import { createECDH } from 'node:crypto';
import test from 'node:test';

import { EncodingError, InvalidPoint } from '../js/medivote/errors.mjs';
import {
  G,
  INFINITY,
  N,
  P,
  POINT_BYTES,
  Point,
  SCALAR_BYTES,
  baseMul,
  hashToPoint,
  hashToScalar,
  modN,
  multiMul,
  randomBytes,
  randomScalar,
  scalarFromBytes,
  scalarFromHex,
  scalarInv,
  scalarToBytes,
  scalarToHex,
} from '../js/medivote/group.mjs';
import { concatBytes } from '../js/medivote/hash.mjs';
import { assertPointEqual, fromHex, stuck, throwsCrypto, toHex, u, withRandom } from './helpers.mjs';

const EDGE_SCALARS = [1n, 2n, 3n, 15n, 16n, 17n, 2n ** 128n, N - 2n, N - 1n, (N - 1n) / 2n, (N + 1n) / 2n,
  2n ** 255n, 0xfn << 252n, (1n << 252n) - 1n];

const be = (value, length = 32) => fromHex(value.toString(16).padStart(2 * length, '0'));

function opensslPub(k) {
  const ecdh = createECDH('secp256k1');
  ecdh.setPrivateKey(Buffer.from(be(k)));
  return new Uint8Array(ecdh.getPublicKey(null, 'compressed'));
}

function scalars(count) {
  return EDGE_SCALARS.concat(Array.from({ length: count }, () => randomScalar()));
}

test('generator and known vectors', () => {
  assert.equal(G.toHex(), '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798');
  assert.equal(G.mul(2n).toHex(), '02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5');
  assert.equal(G.mul(3n).toHex(), '02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9');
  assertPointEqual(G.mul(N - 1n), G.neg());
  assert.equal(POINT_BYTES, 33);
  assert.equal(SCALAR_BYTES, 32);
  assert.equal(P, 2n ** 256n - 2n ** 32n - 977n);
});

test('base multiplication matches OpenSSL', () => {
  for (const k of scalars(25)) {
    assert.deepEqual(baseMul(k).toBytes(), opensslPub(k), `k = ${k.toString(16)}`);
  }
});

test('variable-base multiplication matches OpenSSL ECDH', () => {
  for (let i = 0; i < 12; i++) {
    const a = randomScalar();
    const b = randomScalar();
    const q = G.mul(a);
    const ecdh = createECDH('secp256k1');
    ecdh.setPrivateKey(Buffer.from(be(b)));
    const shared = new Uint8Array(ecdh.computeSecret(Buffer.from(q.toBytes())));
    assert.deepEqual(be(q.mul(b).x), shared);
    assertPointEqual(q.mul(b), G.mul((a * b) % N));
  }
  // every window digit and both ends of the scalar range, on a base that is not G
  const q = hashToPoint('test/group/base');
  for (const k of EDGE_SCALARS) {
    let expected = INFINITY;
    let addend = q;
    for (let e = k; e > 0n; e >>= 1n) {
      if (e & 1n) expected = expected.add(addend);
      addend = addend.add(addend);
    }
    assertPointEqual(q.mul(k), expected, `k = ${k.toString(16)}`);
  }
});

test('group laws', () => {
  const [a, b, c] = [0, 1, 2].map(() => G.mul(randomScalar()));
  assertPointEqual(a.add(b), b.add(a));
  assertPointEqual(a.add(b).add(c), a.add(b.add(c)));
  assertPointEqual(a.add(INFINITY), a);
  assertPointEqual(INFINITY.add(a), a);
  assertPointEqual(a.sub(a), INFINITY);
  assertPointEqual(a.add(a), a.mul(2n));
  assertPointEqual(a.neg().neg(), a);
  assertPointEqual(a.neg().add(a), INFINITY);
  assertPointEqual(INFINITY.mul(5n), INFINITY);
  assertPointEqual(a.mul(0n), INFINITY);
  assertPointEqual(a.mul(N), INFINITY);
  assertPointEqual(INFINITY.add(INFINITY), INFINITY);
  assertPointEqual(INFINITY.neg(), INFINITY);
  assertPointEqual(INFINITY.sub(a), a.neg());
  const k1 = randomScalar();
  const k2 = randomScalar();
  assertPointEqual(a.mul(k1).add(a.mul(k2)), a.mul((k1 + k2) % N));
  assertPointEqual(a.mul(k1).mul(k2), a.mul((k1 * k2) % N));
  assertPointEqual(a.mul(-1n), a.neg());
  assertPointEqual(a.mul(N + 7n), a.mul(7n));
  assertPointEqual(a.mul(-7n), a.mul(7n).neg());
  assert.ok(Point.infinity() === INFINITY && INFINITY.isInfinity && !a.isInfinity);
});

test('multiMul matches the naive sum', () => {
  for (let size = 0; size < 6; size++) {
    const pairs = Array.from({ length: size }, () => [randomScalar(), G.mul(randomScalar())]);
    pairs.push([0n, G], [randomScalar(), INFINITY], [randomScalar(), G], [randomScalar(), G]);
    let expected = INFINITY;
    for (const [k, pt] of pairs) expected = expected.add(pt.mul(k));
    assertPointEqual(multiMul(pairs), expected);
    assertPointEqual(multiMul(new Set(pairs)), expected); // any iterable of pairs
  }
  const q = G.mul(randomScalar());
  assertPointEqual(multiMul([[5n, q], [N - 5n, q]]), INFINITY);
  assertPointEqual(multiMul([[5n, G], [N - 5n, G]]), INFINITY);
  assertPointEqual(multiMul([[3n, q], [-3n, q], [1n, q]]), q);
  assertPointEqual(multiMul([]), INFINITY);
  assertPointEqual(multiMul([[1n, q], [1n, q]]), q.mul(2n)); // the doubling case inside the addition
  assertPointEqual(multiMul([[1n, q], [1n, q.neg()], [2n, G]]), G.mul(2n));
});

test('multiMul refuses anything that is not [BigInt, Point] pairs', () => {
  for (const bad of [null, undefined, 5, [[1, G]], [[1n, null]], [[1n]], [[1n, G, G]], [1n, G], [[1.5, G]],
    [['1', G]], [[true, G]], [[1n, { x: G.x, y: G.y }]]]) {
    throwsCrypto(() => multiMul(bad));
  }
});

test('encoding round trip and rejections', () => {
  for (const k of scalars(10)) {
    const pt = G.mul(k);
    assertPointEqual(Point.fromBytes(pt.toBytes()), pt);
    assertPointEqual(Point.fromHex(pt.toHex()), pt);
    assertPointEqual(Point.fromBytes(Buffer.from(pt.toBytes())), pt);
  }
  throwsCrypto(() => INFINITY.toBytes());
  throwsCrypto(() => INFINITY.toHex());
  const good = G.toBytes();
  const badInputs = [
    new Uint8Array(0), good.subarray(0, 32), concatBytes(good, Uint8Array.of(0)), new Uint8Array(33),
    concatBytes(Uint8Array.of(4), good.subarray(1)), concatBytes(Uint8Array.of(0), good.subarray(1)),
    concatBytes(Uint8Array.of(2), be(P)), concatBytes(Uint8Array.of(2), be(P + 1n)),
    concatBytes(Uint8Array.of(2), be(5n)), // x = 5 is not on the curve
    concatBytes(Uint8Array.of(3), be(2n ** 256n - 1n)),
    Array.from(good), G.toHex(), null, undefined, good.buffer,
  ];
  for (const bad of badInputs) throwsCrypto(() => Point.fromBytes(bad), InvalidPoint);
  const hex = G.toHex();
  for (const bad of [hex.toUpperCase(), hex.slice(0, -2), 'zz'.repeat(33), 5, null, undefined, good,
    hex + '00', ' ' + hex.slice(1), '0x' + hex.slice(2), '04' + hex.slice(2), '02' + '00'.repeat(32)]) {
    throwsCrypto(() => Point.fromHex(bad), InvalidPoint);
  }
  // both square roots: prefix 02 and 03 decode to a point and its negation
  const odd = Point.fromHex('03' + hex.slice(2));
  assertPointEqual(odd, G.neg());
  assert.equal(odd.toHex(), '03' + hex.slice(2));
});

test('point validation and immutability', () => {
  for (const [x, y] of [[1n, 1n], [null, 1n], [1n, null], [G.x, G.y + 1n], [G.x + P, G.y], [G.x, -G.y],
    [Number(1), Number(1)], ['1', '1'], [undefined, undefined], [G.x, undefined]]) {
    throwsCrypto(() => new Point(x, y), InvalidPoint);
  }
  assertPointEqual(new Point(G.x, G.y), G);
  assertPointEqual(new Point(G.x, P - G.y), G.neg());
  assert.ok(new Point(null, null).isInfinity);
  // no forged token can skip the curve check
  throwsCrypto(() => new Point(1n, 1n, Symbol('unchecked')), InvalidPoint);
  throwsCrypto(() => new Point(1n, 1n, true), InvalidPoint);
  assert.throws(() => {
    G.extra = 5; // modules are strict, so writing to a frozen object throws
  }, TypeError);
  assert.ok(Object.isFrozen(G));
  assert.ok(G.equals(G.mul(1n)) && G.equals(Point.fromBytes(G.toBytes())));
  assert.ok(!G.equals(G.neg()) && !G.equals(null) && !G.equals(G.toHex()) && !G.equals({ x: G.x, y: G.y }));
  throwsCrypto(() => INFINITY.x);
  throwsCrypto(() => INFINITY.y);
  for (const bad of [1.5, 1, true, '2', null, undefined]) {
    assert.throws(() => G.mul(bad), TypeError);
    assert.throws(() => baseMul(bad), TypeError);
  }
  for (const bad of [null, undefined, 5, { x: G.x, y: G.y }, G.toBytes()]) {
    assert.throws(() => G.add(bad), TypeError);
    assert.throws(() => G.sub(bad), TypeError);
  }
  assert.ok(Point.isPoint(G) && Point.isPoint(INFINITY));
  for (const fake of [null, undefined, {}, { x: G.x, y: G.y }, Object.create(Point.prototype), G.toBytes()]) {
    assert.ok(!Point.isPoint(fake));
  }
  assert.equal(String(G), `Point(${G.toHex()})`);
  assert.equal(String(INFINITY), 'Point(infinity)');
});

test('scalar helpers', () => {
  for (const k of [0n, 1n, N - 1n]) {
    assert.equal(scalarFromBytes(scalarToBytes(k), true), k);
    assert.equal(scalarFromHex(scalarToHex(k), true), k);
  }
  assert.equal(scalarToHex(1n), '00'.repeat(31) + '01');
  assert.equal(scalarFromHex('00'.repeat(31) + '01'), 1n);
  for (const bad of [-1n, N, N + 1n, true, '1', 1, 1.5, null, undefined]) throwsCrypto(() => scalarToBytes(bad));
  throwsCrypto(() => scalarFromBytes(new Uint8Array(32)));
  throwsCrypto(() => scalarFromBytes(be(N)));
  throwsCrypto(() => scalarFromBytes(be(N), true));
  throwsCrypto(() => scalarFromBytes(be(2n ** 256n - 1n)));
  throwsCrypto(() => scalarFromBytes(new Uint8Array(31).fill(1)));
  throwsCrypto(() => scalarFromBytes(new Uint8Array(33).fill(1)));
  throwsCrypto(() => scalarFromBytes('00'.repeat(32)));
  throwsCrypto(() => scalarFromBytes(Array(32).fill(1)));
  for (const bad of ['AA'.repeat(32), 'aa'.repeat(31), 'aa'.repeat(33), '0x' + 'aa'.repeat(31), ' ' + 'a'.repeat(63),
    '+' + '1'.repeat(63), '00'.repeat(32), scalarToHex(N - 1n).replace(/40$/, '41'), 'ff'.repeat(32), 5, null,
    undefined, new Uint8Array(32)]) {
    throwsCrypto(() => scalarFromHex(bad));
  }
  assert.equal(scalarFromHex(scalarToHex(N - 1n)), N - 1n);
  const k = randomScalar();
  assert.equal((k * scalarInv(k)) % N, 1n);
  assert.equal(scalarInv(N + 2n), scalarInv(2n));
  assert.equal(modN(-1n), N - 1n);
  assert.equal(modN(N), 0n);
  for (const bad of [N, 0n, 2n * N, 1, '1', null]) throwsCrypto(() => scalarInv(bad));
});

test('random scalars: in range, distinct, and a broken generator is reported', () => {
  const seen = new Set();
  for (let i = 0; i < 200; i++) {
    const k = randomScalar();
    assert.ok(typeof k === 'bigint' && k >= 1n && k < N);
    seen.add(k);
  }
  assert.equal(seen.size, 200);
  assert.equal(randomBytes(32).length, 32);
  assert.notEqual(toHex(randomBytes(32)), toHex(randomBytes(32)));
  // rejection sampling: zero and values at or above N are never returned
  throwsCrypto(() => withRandom(stuck(0x00), () => randomScalar()));
  throwsCrypto(() => withRandom(stuck(0xff), () => randomScalar()));
  // a value just below N is accepted as it is, with no reduction
  const top = be(N - 1n);
  assert.equal(withRandom((array) => array.set(top), () => randomScalar()), N - 1n);
  // N itself is rejected and the next draw is used: no modulo bias at the edge
  const draws = [be(N), new Uint8Array(32), be(N + 5n), be(7n)];
  let calls = 0;
  assert.equal(withRandom((array) => array.set(draws[calls++]), () => randomScalar()), 7n);
  assert.equal(calls, 4);
  assert.equal(randomBytes(4).length, 4); // the real generator is back
});

test('hash to scalar and hash to point', () => {
  const a = u('a');
  assert.equal(hashToScalar('t', a), hashToScalar('t', a));
  assert.notEqual(hashToScalar('t', a), hashToScalar('u', a));
  assert.notEqual(hashToScalar('t', u('ab')), hashToScalar('t', a, u('b')));
  const h = hashToScalar('t', randomBytes(8));
  assert.ok(typeof h === 'bigint' && h >= 0n && h < N);
  const h1 = hashToPoint('t', a);
  const h2 = hashToPoint('t', a);
  assert.ok(h1.equals(h2) && !h1.isInfinity);
  assert.ok(!hashToPoint('t', u('b')).equals(h1) && !hashToPoint('u', a).equals(h1));
  assertPointEqual(Point.fromBytes(h1.toBytes()), h1);
  assertPointEqual(h1.mul(N), INFINITY);
  assert.equal(h1.y & 1n, 0n); // the even root, as in Python
  assertPointEqual(new Point(h1.x, h1.y), h1);
  for (const bad of ['a', 5, null, undefined]) {
    assert.throws(() => hashToScalar('t', bad), EncodingError);
    assert.throws(() => hashToPoint('t', bad), EncodingError);
  }
});
