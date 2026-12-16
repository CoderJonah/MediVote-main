// Independent security review of the JavaScript cryptography: language traps,
// the hand-written hashes, randomness, decoding, the sealed box and hostile
// input.  The differential tests against Python are in
// review_differential.test.mjs (driven by tests/interop/test_js_review.py).
//
// Each test names the question from the review brief it answers.

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { runInNewContext } from 'node:vm';

import * as bitproof from '../js/medivote/bitproof.mjs';
import * as codec from '../js/medivote/codec.mjs';
import * as elgamal from '../js/medivote/elgamal.mjs';
import { CryptoError, EncodingError, InvalidPoint, InvalidProof, MediVoteError } from '../js/medivote/errors.mjs';
import * as group from '../js/medivote/group.mjs';
import * as hash from '../js/medivote/hash.mjs';
import * as kem from '../js/medivote/kem.mjs';
import * as ring from '../js/medivote/ring.mjs';
import * as sigma from '../js/medivote/sigma.mjs';
import { rejectsCrypto, stuck, testKeys, testSecrets, throwsCrypto, withRandom } from './helpers.mjs';

const { G, N, P, INFINITY, Point, baseMul } = group;
const { utf8 } = hash;
const { toHex } = codec;

const SOURCES = join(dirname(fileURLToPath(import.meta.url)), '..', 'js', 'medivote');
/** The modules this review covers. */
const REVIEWED = ['bitproof', 'codec', 'elgamal', 'errors', 'group', 'hash', 'index', 'kem', 'ring', 'sigma'].map((name) => `${name}.mjs`);
const CTX = utf8('review/context');
const MSG = utf8('review/message');
const TAG = utf8('review/election');
const X = group.hashToScalar('review/key', utf8('x'));
const K = baseMul(X);
const H = group.hashToPoint('review/base');
const SECRETS = testSecrets(5, 'review/ring/key');
const KEYS = testKeys(SECRETS);

const text = (bytes) => new TextDecoder().decode(bytes);
const throwsEncoding = (fn) => assert.throws(fn, (error) => error instanceof EncodingError);

/** Reproducible filler bytes (test content only, not a secret). */
function filler(length, seed = 1) {
  const out = new Uint8Array(length);
  let state = seed >>> 0;
  for (let i = 0; i < length; i++) {
    state = (Math.imul(state, 1103515245) + 12345) >>> 0;
    out[i] = state >>> 16;
  }
  return out;
}

// == 4. hash.mjs against node:crypto =================================================
//
// Why the module exists: Web Crypto's digest is asynchronous, and hash-to-point,
// Fiat-Shamir challenges and the ring walk hash once per step inside synchronous
// code that is ported line for line from Python.  So SHA-256 and SHA-512 are
// implemented here, and these tests pin them to the platform's implementation.

const nodeHash = (name, data) => new Uint8Array(createHash(name).update(data).digest());

test('hash: sha256 and sha512 equal node:crypto for every length 0..300 and around later block boundaries', () => {
  const lengths = new Set();
  for (let n = 0; n <= 300; n++) lengths.add(n);
  for (const block of [64, 128]) {
    for (const blocks of [3, 4, 8, 16, 100, 1000]) {
      for (let delta = -18; delta <= 18; delta++) lengths.add(block * blocks + delta);
    }
  }
  const pool = filler(140000, 7);
  let offset = 0;
  for (const n of lengths) {
    offset = (offset + 13) % 1000;
    const view = pool.subarray(offset, offset + n); // a view with a byte offset, not a fresh buffer
    assert.equal(toHex(hash.sha256(view)), toHex(nodeHash('sha256', view)), `sha256 of ${n} bytes`);
    assert.equal(toHex(hash.sha512(view)), toHex(nodeHash('sha512', view)), `sha512 of ${n} bytes`);
  }
});

test('hash: multi-megabyte input, extreme bytes and input left untouched', () => {
  const big = filler(5 * 1024 * 1024 + 3, 99);
  const copy = Uint8Array.from(big);
  assert.equal(toHex(hash.sha256(big)), toHex(nodeHash('sha256', big)));
  assert.equal(toHex(hash.sha512(big)), toHex(nodeHash('sha512', big)));
  assert.ok(hash.bytesEqual(big, copy), 'hashing must not write to its input');
  for (const byte of [0x00, 0xff, 0x80]) {
    const flat = new Uint8Array(1024 * 1024 + 55).fill(byte);
    assert.equal(toHex(hash.sha256(flat)), toHex(nodeHash('sha256', flat)));
    assert.equal(toHex(hash.sha512(flat)), toHex(nodeHash('sha512', flat)));
  }
  // a Node Buffer from the shared pool has a non-zero byteOffset into a larger ArrayBuffer
  const pooled = Buffer.from('pooled buffer');
  assert.equal(toHex(hash.sha256(pooled)), toHex(nodeHash('sha256', pooled)));
  for (const bad of ['abc', [1, 2], new ArrayBuffer(4), new Uint16Array(2), new DataView(new ArrayBuffer(2)), null, undefined, 5]) {
    throwsEncoding(() => hash.sha256(bad));
    throwsEncoding(() => hash.sha512(bad));
  }
});

// == 2. JavaScript-specific traps ======================================================

test('codec: integers at the edge of 2**53 are refused, never rounded', () => {
  for (const literal of ['9007199254740991', '-9007199254740991', '0', '-1']) {
    const value = codec.canonicalLoads(utf8(literal));
    assert.equal(value, Number(literal));
    assert.equal(text(codec.canonicalBytes(value)), literal);
  }
  const refused = ['9007199254740992', '9007199254740993', '-9007199254740992', '9007199254740993000', '1e3', '1E3',
    '1.0', '-0', '1e400', '-1e400', '0.1e1', '10e-1', '1' + '0'.repeat(400), '01', '+1', '0x10', '1n'];
  for (const literal of refused) {
    throwsEncoding(() => codec.canonicalLoads(utf8(literal)));
    throwsEncoding(() => codec.canonicalLoads(utf8(`{"a":[${literal}]}`)));
  }
  for (const value of [2 ** 53, -(2 ** 53), 2 ** 53 + 2, 1.5, NaN, Infinity, -Infinity, 1e21, 5n, 0n, 2n ** 64n]) {
    throwsEncoding(() => codec.canonicalBytes(value));
    throwsEncoding(() => codec.canonicalBytes({ a: [value] }));
  }
  assert.equal(text(codec.canonicalBytes([-0, 1.0, 1e3])), '[0,1,1000]'); // documented: one number type
});

test('codec: strings are neither normalised nor replaced; surrogates and control characters', () => {
  const nfc = 'é';
  const nfd = 'é';
  assert.notEqual(toHex(codec.canonicalBytes(nfc)), toHex(codec.canonicalBytes(nfd)));
  assert.equal(codec.canonicalLoads(codec.canonicalBytes(nfd)), nfd);
  assert.equal(text(codec.canonicalBytes('\u0000\u001f\u007f 😀"\\/\n')),
    '"\\u0000\\u001f\u007f 😀\\"\\\\/\\n"');
  for (const lone of ['\ud800', '\udc00', 'a\ud83d', '\ude00\ud83d', '\ud800\ud800']) {
    throwsEncoding(() => codec.canonicalBytes(lone));
    throwsEncoding(() => codec.canonicalBytes({ a: lone }));
    throwsEncoding(() => codec.canonicalBytes({ [lone]: 1 }));
    throwsEncoding(() => hash.utf8(lone));
    throwsEncoding(() => codec.taggedHash(lone));
    assert.equal(hash.isWellFormed(lone), false);
  }
  // escaped lone surrogates and raw CESU-8 bytes are refused by the decoder too
  for (const bytes of [utf8('"\\ud800"'), utf8('"\\udc00\\ud800"'), Uint8Array.of(0x22, 0xed, 0xa0, 0x80, 0x22),
    Uint8Array.of(0x22, 0xc0, 0x80, 0x22), Uint8Array.of(0xef, 0xbb, 0xbf, 0x31), utf8('"\\u0041"'), utf8('"\\/"'),
    utf8('"\\u001F"'), Uint8Array.of(0x22, 0x00, 0x22)]) {
    throwsEncoding(() => codec.canonicalLoads(bytes));
  }
});

test('codec: key order is byte order whatever order JavaScript enumerates keys in', () => {
  // integer-like keys are enumerated first and numerically by the engine
  const value = { b: 1, 10: 2, 9: 3, a: 4, B: 5, '01': 6 };
  assert.equal(text(codec.canonicalBytes(value)), '{"01":6,"10":2,"9":3,"B":5,"a":4,"b":1}');
  assert.deepEqual(codec.canonicalLoads(utf8('{"10":2,"9":3}')), { 9: 3, 10: 2 });
  throwsEncoding(() => codec.canonicalLoads(utf8('{"9":3,"10":2}')));
  throwsEncoding(() => codec.canonicalLoads(utf8('{"a":1,"a":1}')));
  for (const key of ['', 'é', 'a\u0000', '\u007f', 'a\nb', '😀']) {
    throwsEncoding(() => codec.canonicalBytes({ [key]: 1 }));
  }
});

test('codec: __proto__, constructor and toString decode to own data properties and pollute nothing', () => {
  const before = Object.getOwnPropertyNames(Object.prototype).sort().join();
  const data = utf8('{"__proto__":{"polluted":1},"constructor":{"prototype":{"polluted":2}},"toString":"x"}');
  const obj = codec.canonicalLoads(data);
  assert.equal({}.polluted, undefined);
  assert.equal(Object.getOwnPropertyNames(Object.prototype).sort().join(), before);
  assert.equal(Object.getPrototypeOf(obj), Object.prototype);
  assert.ok(Object.hasOwn(obj, '__proto__') && Object.hasOwn(obj, 'constructor'));
  assert.equal(toHex(codec.canonicalBytes(obj)), toHex(data)); // round trip keeps the odd keys
  assert.equal(toHex(codec.hashObj('t', obj)), toHex(codec.taggedHash('t', data)));

  // The strict decoders see own keys only: fields supplied through a prototype are not fields.
  const c = group.scalarToHex(1n);
  const proof = { c, s: c };
  assert.ok(sigma.SigmaProof.fromDict(proof) instanceof sigma.SigmaProof);
  const smuggled = [
    Object.create(proof),
    JSON.parse(`{"__proto__":{"c":"${c}","s":"${c}"}}`),
    JSON.parse(`{"c":"${c}","s":"${c}","__proto__":{"x":1}}`),
    JSON.parse(`{"c":"${c}","s":"${c}","constructor":1}`),
    Object.assign(Object.create(null), proof, { toString: 1 }),
    Object.defineProperty({ c }, 's', { value: c, enumerable: false }),
    { c, s: c, [Symbol('extra')]: 1 },
    Object.assign([], proof),
    new (class Proof { constructor() { Object.assign(this, proof); } })(),
  ];
  for (const value of smuggled) throwsCrypto(() => sigma.SigmaProof.fromDict(value));
  assert.ok(sigma.SigmaProof.fromDict(Object.assign(Object.create(null), proof)) instanceof sigma.SigmaProof);
  throwsCrypto(() => elgamal.Ciphertext.fromObj(JSON.parse(`{"__proto__":{"a":"${G.toHex()}","b":"${G.toHex()}"}}`)));
  throwsCrypto(() => ring.RingSignature.fromObj(JSON.parse(`{"__proto__":{"c0":"${c}","key_image":"${G.toHex()}","s":["${c}"]}}`)));
  throwsCrypto(() => kem.SealedBox.fromObj(Object.create({ ct: '00'.repeat(16), ephemeral: G.toHex(), proof })));
  assert.equal({}.polluted, undefined);
});

test('codec: hasExactKeys and isPlainObject never throw', () => {
  assert.equal(codec.hasExactKeys({ a: 1 }, ['a']), true);
  for (const keys of [undefined, null, 'a', 5, {}, new Set(['a'])]) {
    assert.equal(codec.hasExactKeys({ a: 1 }, keys), false);
  }
  for (const value of [null, undefined, 5, 'a', [], new Map(), new Date(), () => 1, Symbol('s')]) {
    assert.equal(codec.hasExactKeys(value, []), false);
    assert.equal(codec.isPlainObject(value), false);
  }
  assert.equal(hash.isWellFormed(5), false);
  assert.equal(hash.isWellFormed(undefined), false);
  assert.equal(hash.isWellFormed(['a']), false);
});

test('codec: the size limit of canonicalLoads cannot be switched off by a bad argument', () => {
  const data = utf8('[1,2,3]');
  assert.deepEqual(codec.canonicalLoads(data, data.length), [1, 2, 3]);
  throwsEncoding(() => codec.canonicalLoads(data, data.length - 1));
  for (const limit of [NaN, '100', -1, 1.5, 100n, {}, [], Infinity, true]) {
    throwsEncoding(() => codec.canonicalLoads(data, limit));
  }
  // nesting: bounded, and a megabyte of brackets is an error, not a crash
  assert.ok(codec.canonicalLoads(utf8('['.repeat(32) + ']'.repeat(32))));
  throwsEncoding(() => codec.canonicalLoads(utf8('['.repeat(34) + ']'.repeat(34))));
  throwsEncoding(() => codec.canonicalLoads(utf8('['.repeat(1_000_000) + ']'.repeat(1_000_000))));
  throwsEncoding(() => codec.canonicalLoads(utf8('{"a":'.repeat(200_000) + '1' + '}'.repeat(200_000))));
  const cyclic = [];
  cyclic.push(cyclic);
  throwsEncoding(() => codec.canonicalBytes(cyclic));
  throwsEncoding(() => codec.canonicalLoads(new Uint8Array(codec.DEFAULT_MAX_BYTES + 1)));
});

test('codec: hex is lower case, even length, ASCII only, and megabytes of it do not overflow the regexp engine', () => {
  for (const bad of ['A0', 'a', 'abc', ' ab', 'ab ', 'ab\n', '0x', '００', 'ab\u0000', 'a b', '١١']) {
    throwsEncoding(() => codec.fromHex(bad));
  }
  for (const bad of [null, undefined, 5, ['ab'], new String('ab'), utf8('ab')]) throwsEncoding(() => codec.fromHex(bad));
  assert.equal(codec.fromHex('ab'.repeat(4_000_000)).length, 4_000_000);
  throwsEncoding(() => codec.fromHex('ab'.repeat(4_000_000) + 'g'));
  throwsEncoding(() => codec.fromHex('00ff', 3));
  throwsEncoding(() => codec.fromHex('00ff', '2'));
  assert.equal(codec.fromHex('00ff', 2).buffer.byteLength, 2); // a fresh buffer of exactly that size
});

test('views: byte offsets are honoured and nothing keeps a reference to a caller buffer', async () => {
  const backing = new Uint8Array(200).fill(0xee);
  backing.set(G.toBytes(), 10);
  const view = backing.subarray(10, 43);
  const point = Point.fromBytes(view);
  backing.fill(0);
  assert.ok(point.equals(G));
  const out = G.toBytes();
  out.fill(0);
  assert.equal(G.toHex(), '0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798');
  const scalarBytes = group.scalarToBytes(5n);
  scalarBytes.fill(0xff);
  assert.equal(group.scalarToHex(5n), '05'.padStart(64, '0'));

  const json = utf8('xx{"a":1}yy');
  assert.deepEqual(codec.canonicalLoads(json.subarray(2, 9)), { a: 1 });
  assert.deepEqual(codec.canonicalLoads(Buffer.from('{"a":1}')), { a: 1 });
  const part = filler(64, 3);
  const inside = new Uint8Array(100);
  inside.set(part, 20);
  assert.equal(toHex(codec.taggedHash('t', inside.subarray(20, 84))), toHex(codec.taggedHash('t', part)));
  assert.equal(toHex(inside.subarray(20, 84)), toHex(part));

  // a proof, signature or box made from a buffer does not change when the buffer does
  const context = Uint8Array.from(CTX);
  const message = Uint8Array.from(MSG);
  const proof = sigma.schnorrProve(X, context);
  const signature = ring.sign(message, KEYS.slice(0, 2), SECRETS[0], context);
  const pending = kem.seal(K, message, context); // the copy must be taken before the first await
  context.fill(0);
  message.fill(0);
  const box = await pending;
  assert.equal(sigma.schnorrVerify(K, proof, CTX), true);
  assert.equal(ring.verify(MSG, KEYS.slice(0, 2), signature, CTX), true);
  assert.deepEqual(await kem.openBox(X, box, CTX), MSG);
  const opening = kem.openBox(X, box, context.fill(0).map((_, i) => CTX[i]));
  assert.deepEqual(await opening, MSG);

  // The provers hash one private copy of the context, taken on entry.  Here the caller's array is wiped while
  // the proof is being made (from inside the generator, the only code that runs in between): the proof is
  // still for the context that was passed in, and the nonce and the challenge saw the same bytes.
  for (const prove of [(live) => [sigma.schnorrProve(X, live), (p, c) => sigma.schnorrVerify(K, p, c)],
    (live) => [sigma.dleqProve(X, G, H, live), (p, c) => sigma.dleqVerify(G, K, H, H.mul(X), p, c)]]) {
    const live = Uint8Array.from(CTX);
    const [made, check] = withRandom((array) => {
      array.fill(7);
      live.fill(0);
    }, () => prove(live));
    assert.equal(check(made, CTX), true);
    assert.equal(check(made, live), false);
  }
});

test('BigInt: negative and oversized scalars reduce like Python %, never like JavaScript %', () => {
  assert.equal(group.modN(-1n), N - 1n);
  assert.equal(group.modN(-N), 0n);
  assert.equal(group.modN(-N - 5n), N - 5n);
  assert.equal(group.modN(2n ** 300n), (2n ** 300n) % N);
  assert.ok(G.mul(-1n).equals(G.neg()));
  assert.ok(G.mul(-5n).equals(G.mul(N - 5n)));
  assert.ok(H.mul(-5n).equals(H.mul(5n).neg()));
  assert.ok(G.mul(N).isInfinity && G.mul(-N).isInfinity && H.mul(2n * N).isInfinity);
  assert.ok(G.mul(N + 1n).equals(G) && H.mul(2n ** 300n).equals(H.mul((2n ** 300n) % N)));
  assert.ok(group.multiMul([[-1n, G], [1n, G]]).isInfinity);
  assert.ok(group.multiMul([[-3n, H], [N + 4n, H]]).equals(H));
  assert.equal(group.scalarInv(-1n), N - 1n);
  const [ct] = elgamal.encrypt(K, -1n, 9n);
  assert.ok(ct.equals(elgamal.encrypt(K, N - 1n, 9n + N)[0]));
  // a Number is never silently taken for a scalar or mixed into BigInt arithmetic
  for (const bad of [5, 5.5, '5', true, null, undefined, NaN]) {
    throwsCrypto(() => group.modN(bad));
    throwsCrypto(() => group.scalarToBytes(bad));
    throwsCrypto(() => group.scalarInv(bad));
    throwsCrypto(() => group.multiMul([[bad, G]]));
    throwsCrypto(() => elgamal.encrypt(K, bad, 5n));
    throwsCrypto(() => sigma.schnorrProve(bad, CTX));
    throwsCrypto(() => sigma.deriveNonce(bad, 't'));
  }
});

// == 5. points and scalars ===============================================================

const md = (a, m = P) => ((a % m) + m) % m;

function refInv(a) {
  let [r0, r1, t0, t1] = [P, md(a), 0n, 1n];
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1, t0, t1] = [r1, r0 - q * r1, t1, t0 - q * t1];
  }
  return md(t0);
}

/** Affine textbook addition; `null` is the point at infinity.  Slow and obviously right. */
function refAdd(p, q) {
  if (p === null) return q;
  if (q === null) return p;
  const [x1, y1] = p;
  const [x2, y2] = q;
  let slope;
  if (x1 === x2) {
    if (md(y1 + y2) === 0n) return null;
    slope = md(3n * x1 * x1 * refInv(2n * y1));
  } else {
    slope = md((y2 - y1) * refInv(x2 - x1));
  }
  const x3 = md(slope * slope - x1 - x2);
  return [x3, md(slope * (x1 - x3) - y1)];
}

function refMul(k, p) {
  let scalar = md(k, N);
  let result = null;
  let addend = p;
  while (scalar > 0n) {
    if (scalar & 1n) result = refAdd(result, addend);
    addend = refAdd(addend, addend);
    scalar >>= 1n;
  }
  return result;
}

const sameAsRef = (point, ref) => (ref === null ? point.isInfinity : !point.isInfinity && point.x === ref[0] && point.y === ref[1]);

test('group: multiplication agrees with a textbook affine double-and-add', () => {
  const g = [G.x, G.y];
  const h = [H.x, H.y];
  const scalars = [0n, 1n, 2n, 3n, 15n, 16n, 17n, N - 1n, N, N + 1n, -1n, -2n, 2n ** 255n, 2n ** 256n - 1n, (N - 1n) / 2n,
    (N + 1n) / 2n, 0xffffffffffffffffn, 1n << 128n, group.hashToScalar('review/k', utf8('1')), group.hashToScalar('review/k', utf8('2'))];
  for (const k of scalars) {
    assert.ok(sameAsRef(G.mul(k), refMul(k, g)), `G * ${k}`);
    assert.ok(sameAsRef(H.mul(k), refMul(k, h)), `H * ${k}`);
  }
  for (let i = 0; i + 1 < scalars.length; i++) {
    const [a, b] = [scalars[i], scalars[i + 1]];
    const expected = refAdd(refMul(a, g), refMul(b, h));
    assert.ok(sameAsRef(group.multiMul([[a, G], [b, H]]), expected), `${a}*G + ${b}*H`);
    assert.ok(sameAsRef(G.mul(a).add(H.mul(b)), expected));
    assert.ok(sameAsRef(G.mul(a).sub(G.mul(b)), refMul(a - b, g)));
  }
  assert.ok(sameAsRef(group.multiMul([[5n, H], [7n, H], [N - 12n, H]]), null)); // repeated point, cancels
  assert.ok(sameAsRef(group.multiMul([[5n, H], [5n, H.neg()]]), null));
  assert.ok(sameAsRef(group.multiMul([[2n, H], [3n, H]]), refMul(5n, h)));
});

test('points: off-curve, identity, non-canonical and out-of-range encodings are all refused', () => {
  const onCurve = (x) => {
    const y2 = md(x * x * x + 7n);
    let y = 1n;
    let base = y2;
    for (let e = (P + 1n) / 4n; e > 0n; e >>= 1n) {
      if (e & 1n) y = (y * base) % P;
      base = (base * base) % P;
    }
    return (y * y) % P === y2;
  };
  const encode = (prefix, x) => {
    const out = new Uint8Array(33);
    out[0] = prefix;
    out.set(codec.fromHex(x.toString(16).padStart(64, '0')), 1);
    return out;
  };
  const invalid = (bytes) => assert.throws(() => Point.fromBytes(bytes), (error) => error instanceof InvalidPoint);
  let off = 0;
  let on = 0;
  for (let x = 0n; x < 60n; x++) {
    if (onCurve(x)) {
      on += 1;
      const even = Point.fromBytes(encode(2, x));
      const odd = Point.fromBytes(encode(3, x));
      assert.ok(even.y % 2n === 0n && odd.y % 2n === 1n && even.neg().equals(odd) && even.x === x);
      assert.equal(toHex(even.toBytes()), toHex(encode(2, x)));
    } else {
      off += 1;
      invalid(encode(2, x));
      invalid(encode(3, x));
      throwsCrypto(() => Point.fromHex(toHex(encode(2, x))));
    }
    for (const prefix of [0, 1, 4, 5, 6, 7, 0x82, 0xff]) invalid(encode(prefix, x));
  }
  assert.ok(on > 10 && off > 10);
  invalid(encode(2, 0n)); // x = 0 is not on secp256k1
  // x >= p: also the non-canonical spelling x + p of a small valid x
  for (const x of [P, P + 1n, P + 2n, P + 3n, P + 4n, P + 5n, P + 6n, 2n ** 256n - 1n]) {
    invalid(encode(2, x));
    invalid(encode(3, x));
  }
  for (const bytes of [new Uint8Array(33), new Uint8Array(1), new Uint8Array(0), new Uint8Array(32), new Uint8Array(34),
    new Uint8Array(65).fill(4), G.toBytes().subarray(0, 32), Uint8Array.of(...G.toBytes(), 0)]) invalid(bytes);
  for (const bad of [Array.from(G.toBytes()), G.toBytes().buffer, G.toHex(), new Uint16Array(33), null, undefined, G]) invalid(bad);
  for (const bad of [G.toHex().toUpperCase(), G.toHex().slice(2), `${G.toHex()}00`, ` ${G.toHex().slice(1)}`, '00'.repeat(33),
    `04${G.toHex().slice(2)}`, G.toHex().replace('7', 'g'), 5, null, ['02']]) throwsCrypto(() => Point.fromHex(bad));
  // the constructor: on-curve check, canonical coordinates, BigInt only
  assert.ok(new Point(G.x, G.y).equals(G));
  for (const [x, y] of [[G.x, G.y + 1n], [G.x + P, G.y], [G.x, G.y + P], [G.x, -G.y], [-G.x, G.y], [0n, 0n], [G.x, null],
    [null, G.y], [Number(G.x), Number(G.y)], [1, 2], ['1', '2'], [undefined, undefined]]) {
    assert.throws(() => new Point(x, y), (error) => error instanceof InvalidPoint);
  }
  // infinity has no encoding and no decoder produces it
  throwsCrypto(() => INFINITY.toBytes());
  throwsCrypto(() => INFINITY.toHex());
  throwsCrypto(() => G.sub(G).toBytes());
});

test('scalars: 0, N, N + 1, negative, wrong width and wrong type', () => {
  const be = (value) => codec.fromHex(value.toString(16).padStart(64, '0'));
  assert.equal(group.scalarFromBytes(be(1n)), 1n);
  assert.equal(group.scalarFromBytes(be(N - 1n)), N - 1n);
  assert.equal(group.scalarFromBytes(be(0n), true), 0n);
  for (const value of [0n, N, N + 1n, 2n ** 256n - 1n]) throwsCrypto(() => group.scalarFromBytes(be(value)));
  for (const value of [N, N + 1n, 2n ** 256n - 1n]) throwsCrypto(() => group.scalarFromBytes(be(value), true));
  for (const bad of [new Uint8Array(31), new Uint8Array(33), new Uint8Array(0), '00'.repeat(32), Array(32).fill(1), null]) {
    throwsCrypto(() => group.scalarFromBytes(bad, true));
  }
  for (const value of [-1n, N, N + 1n, 2n ** 256n, -N]) throwsCrypto(() => group.scalarToBytes(value));
  for (const bad of ['0'.repeat(63), '0'.repeat(65), `0x${'0'.repeat(62)}`, 'F'.repeat(64), `-${'0'.repeat(63)}`, ` ${'1'.repeat(63)}`,
    `${'1'.repeat(63)}\n`, 'g'.repeat(64), 1, null, undefined, 1n]) throwsCrypto(() => group.scalarFromHex(bad, true));
  assert.equal(group.scalarFromHex('0'.repeat(64), true), 0n);
  throwsCrypto(() => group.scalarFromHex('0'.repeat(64)));
  // zero and out-of-range scalars inside proofs: decoders refuse, verifiers answer false
  const proof = sigma.schnorrProve(X, CTX);
  for (const [c, s] of [[proof.c + N, proof.s], [proof.c, proof.s + N], [proof.c - N, proof.s], [-proof.c, proof.s], [0n, 0n]]) {
    assert.equal(sigma.schnorrVerify(K, new sigma.SigmaProof(c, s), CTX), false);
  }
  const signature = ring.sign(MSG, KEYS.slice(0, 2), SECRETS[0], TAG);
  for (const responses of [[signature.responses[0] + N, signature.responses[1]], [0n, signature.responses[1]], [signature.responses[0] - N, signature.responses[1]]]) {
    assert.equal(ring.verify(MSG, KEYS.slice(0, 2), new ring.RingSignature(signature.keyImage, signature.c0, responses), TAG), false);
  }
  assert.equal(ring.verify(MSG, KEYS.slice(0, 2), new ring.RingSignature(signature.keyImage, signature.c0 + N, signature.responses), TAG), false);
  assert.equal(ring.verify(MSG, KEYS.slice(0, 2), new ring.RingSignature(INFINITY, signature.c0, signature.responses), TAG), false);
});

// == 3. randomness =======================================================================

test('randomness: the only source is crypto.getRandomValues, in one place', () => {
  const files = readdirSync(SOURCES).filter((name) => name.endsWith('.mjs'));
  assert.ok(REVIEWED.every((name) => files.includes(name)));
  // Math.random has no business anywhere in this directory, in modules added later either
  for (const name of files) {
    assert.ok(!/Math\s*\.\s*random/.test(readFileSync(join(SOURCES, name), 'utf8')), `${name} uses Math.random`);
  }
  // The ten reviewed modules: one call site for the generator, and no clock as a stand-in for it.  (Modules
  // other workers add next to these are not held to this here; they were not part of this review.)
  const users = [];
  for (const name of REVIEWED) {
    const source = readFileSync(join(SOURCES, name), 'utf8');
    assert.ok(!/Date\s*\.\s*now|performance\s*\.\s*now|new Date\(/.test(source), `${name} reads the clock`);
    if (/getRandomValues\s*\(/.test(source)) users.push(name);
  }
  assert.deepEqual(users, ['group.mjs']);
});

test('randomness: with no platform generator nothing is made, and nothing falls back to a weaker source', async () => {
  const cryptoObject = globalThis.crypto;
  const original = Object.getOwnPropertyDescriptor(cryptoObject, 'getRandomValues');
  const mathRandom = Math.random;
  let weak = 0;
  Math.random = () => {
    weak += 1;
    return 0.5;
  };
  Object.defineProperty(cryptoObject, 'getRandomValues', { configurable: true, writable: true, value: undefined });
  try {
    throwsCrypto(() => group.randomBytes(32));
    throwsCrypto(() => group.randomScalar());
    throwsCrypto(() => sigma.schnorrProve(X, CTX));
    throwsCrypto(() => sigma.dleqProve(X, G, H, CTX));
    throwsCrypto(() => sigma.deriveNonce(X, 't', CTX));
    throwsCrypto(() => ring.sign(MSG, KEYS.slice(0, 3), SECRETS[1], TAG));
    throwsCrypto(() => elgamal.encrypt(K, 1n));
    throwsCrypto(() => elgamal.rerandomize(K, elgamal.encrypt(K, 1n, 5n)[0]));
    throwsCrypto(() => bitproof.proveBit(K, elgamal.encrypt(K, 1n, 5n)[0], 1n, 5n, CTX));
    await rejectsCrypto(() => kem.seal(K, MSG, CTX));
  } finally {
    if (original) Object.defineProperty(cryptoObject, 'getRandomValues', original);
    else delete cryptoObject.getRandomValues;
    Math.random = mathRandom;
  }
  assert.equal(weak, 0);
  assert.equal(group.randomBytes(32).length, 32);
});

test('randomness: a generator that returns only zeros, or is stuck, never yields a signature that gives up the key', () => {
  // The textbook attack: two responses made with one nonce and two challenges give x = (s - s') / (c - c').
  const recover = (s1, c1, s2, c2) => group.modN((s1 - s2) * group.scalarInv(c1 - c2));
  // It works when a nonce really is reused, so the checks below mean something.
  const k = 0x1234567n;
  const c1 = sigma.challenge('review/attack', utf8('one'));
  const c2 = sigma.challenge('review/attack', utf8('two'));
  assert.equal(recover(group.modN(k + c1 * X), c1, group.modN(k + c2 * X), c2), X);

  for (const fill of [stuck(0x00), stuck(0x01), stuck(0xff)]) {
    // Schnorr and DLEQ: same key, two contexts, the generator giving the same bytes both times
    const one = withRandom(fill, () => sigma.schnorrProve(X, CTX));
    const two = withRandom(fill, () => sigma.schnorrProve(X, MSG));
    assert.ok(sigma.schnorrVerify(K, one, CTX) && sigma.schnorrVerify(K, two, MSG));
    assert.notEqual(recover(one.s, one.c, two.s, two.c), X);
    const d1 = withRandom(fill, () => sigma.dleqProve(X, G, H, CTX));
    const d2 = withRandom(fill, () => sigma.dleqProve(X, G, H, MSG));
    assert.notEqual(recover(d1.s, d1.c, d2.s, d2.c), X);

    // ring signatures: same key and ring, two messages.  s = k - c*x at the signer's position.
    const members = KEYS.slice(0, 4);
    for (const position of [0, 3]) {
      const sign = (message) => withRandom(fill, () => ring.sign(message, members, SECRETS[position], TAG));
      const [a, b] = [sign(MSG), sign(CTX)];
      assert.ok(ring.verify(MSG, members, a, TAG) && ring.verify(CTX, members, b, TAG));
      const challengeAt = (message, signature) => {
        // the challenge the signer answered: walk the ring up to its position
        const base = ring.linkBase(TAG);
        const statement = [ring.ringDigest(members), TAG, signature.keyImage.toBytes(), message];
        let c = signature.c0;
        for (let i = 0; i < position; i++) {
          c = sigma.challenge('lsag', ...statement,
            group.multiMul([[signature.responses[i], G], [c, members[i]]]).toBytes(),
            group.multiMul([[signature.responses[i], base], [c, signature.keyImage]]).toBytes());
        }
        return c;
      };
      const [ca, cb] = [challengeAt(MSG, a), challengeAt(CTX, b)];
      // the relation holds for each signature on its own (so the challenge above is the right one) ...
      const nonceA = group.modN(a.responses[position] + ca * SECRETS[position]);
      const nonceB = group.modN(b.responses[position] + cb * SECRETS[position]);
      assert.notEqual(nonceA, nonceB); // ... and the two nonces differ, so the attack gets nothing
      assert.notEqual(recover(b.responses[position], ca, a.responses[position], cb), SECRETS[position]);
      assert.notEqual(recover(a.responses[position], cb, b.responses[position], ca), SECRETS[position]);
      // no response of one signature turns up in the other, and none is a value the generator handed out
      assert.equal(new Set([...a.responses, ...b.responses]).size, 8);
    }
  }
});

test('randomness: encryption WITHOUT hedge material is not hedged: a stuck generator repeats r (ballots pass a hedge)', () => {
  // A bare encrypt() has no secret to hedge its randomness with.  This test pins that limit so that
  // nobody reads the hedging of signatures and proofs as covering every ciphertext.  Casting a ballot
  // passes hedge material made from the voter's key (voterside_v2.test.mjs tests that path).
  const [first, r1] = withRandom(stuck(0x01), () => elgamal.encrypt(K, 0n));
  const [second, r2] = withRandom(stuck(0x01), () => elgamal.encrypt(K, 1n));
  assert.equal(r1, r2);
  assert.ok(first.a.equals(second.a));
  assert.ok(second.b.sub(first.b).equals(G)); // the difference of the two votes, in the clear
  // a generator that returns only zeros (or only ones) is at least refused outright
  throwsCrypto(() => withRandom(stuck(0x00), () => elgamal.encrypt(K, 1n)));
  throwsCrypto(() => withRandom(stuck(0xff), () => elgamal.encrypt(K, 1n)));
  // and with a working generator two encryptions of one message share nothing
  const [x1] = elgamal.encrypt(K, 1n);
  const [x2] = elgamal.encrypt(K, 1n);
  assert.ok(!x1.a.equals(x2.a) && !x1.b.equals(x2.b));
  // With hedge material the same stuck generator no longer gives the two votes one r.
  const hedge = new Uint8Array(32).fill(7);
  const [h0, s0] = withRandom(stuck(0x01), () => elgamal.encrypt(K, 0n, null, hedge));
  const [h1, s1] = withRandom(stuck(0x01), () => elgamal.encrypt(K, 1n, null, hedge));
  assert.notEqual(s0, s1);
  assert.ok(!h1.b.sub(h0.b).equals(G));
  // and all-zero or all-one bytes are no longer fatal: the draw goes into a hash
  for (const byte of [0x00, 0xff]) assert.ok(withRandom(stuck(byte), () => elgamal.encrypt(K, 1n, null, hedge))[1] > 0n);
});

test('randomness: randomBytes validates its length instead of returning nothing or a platform error', () => {
  assert.equal(group.randomBytes(0).length, 0);
  assert.equal(group.randomBytes(32).length, 32);
  assert.equal(group.randomBytes(65536).length, 65536);
  assert.notEqual(toHex(group.randomBytes(32)), toHex(group.randomBytes(32)));
  for (const bad of [undefined, null, -1, 1.5, NaN, Infinity, '32', 32n, [32], {}, true, 65537, 2 ** 31, 2 ** 53]) {
    throwsCrypto(() => group.randomBytes(bad));
  }
});

test('randomness: randomScalar is rejection sampling over 32 fresh bytes, with no modular reduction', () => {
  const be = (value) => codec.fromHex(value.toString(16).padStart(64, '0'));
  const asked = [];
  const feed = (values) => {
    let call = 0;
    return (array) => {
      asked.push([array.constructor.name, array.length]);
      array.set(be(values[Math.min(call++, values.length - 1)]));
    };
  };
  // N + 7 would be 7 after a reduction; rejection sampling must skip it and take the next draw
  assert.equal(withRandom(feed([N + 7n, N, 0n, 2n ** 256n - 1n, 12345n]), () => group.randomScalar()), 12345n);
  assert.equal(withRandom(feed([N - 1n]), () => group.randomScalar()), N - 1n);
  assert.equal(withRandom(feed([1n]), () => group.randomScalar()), 1n);
  assert.ok(asked.every(([type, length]) => type === 'Uint8Array' && length === 32));
  throwsCrypto(() => withRandom(feed([N]), () => group.randomScalar())); // a stuck generator is reported, not looped on
});

test('randomness: nonces are hedged: a stuck generator still gives a statement- and secret-dependent nonce', () => {
  const nonceOf = (x, context, base = G) => {
    const proof = withRandom(stuck(0x01), () => sigma.schnorrProve(x, context, base));
    assert.equal(sigma.schnorrVerify(base.mul(x), proof, context, base), true);
    return group.modN(proof.s - proof.c * x);
  };
  const reference = nonceOf(X, CTX);
  assert.equal(nonceOf(X, CTX), reference); // the generator really is stuck
  const others = [nonceOf(X, MSG), nonceOf(X + 1n, CTX), nonceOf(X, CTX, H), nonceOf(N - X, CTX)];
  assert.equal(new Set([reference, ...others]).size, 5);

  const dleqNonce = (x, b2, context) => {
    const proof = withRandom(stuck(0x01), () => sigma.dleqProve(x, G, b2, context));
    return group.modN(proof.s - proof.c * x);
  };
  assert.equal(new Set([dleqNonce(X, H, CTX), dleqNonce(X, H, MSG), dleqNonce(X, K, CTX), dleqNonce(X + 1n, H, CTX), reference]).size, 5);

  // with a working generator the same statement never repeats a nonce
  const fresh = Array.from({ length: 8 }, () => {
    const proof = sigma.schnorrProve(X, CTX);
    return group.modN(proof.s - proof.c * X);
  });
  assert.equal(new Set(fresh).size, 8);
});

test('randomness: a set-membership proof under a stuck generator repeats no scalar across branches or statements', () => {
  const allowed = Array.from({ length: 16 }, (_, i) => BigInt(i));
  const [ct, r] = elgamal.encrypt(K, 3n, 0x1234n);
  const prove = (context) => withRandom(stuck(0x01), () => bitproof.proveInSet(K, ct, 3n, r, allowed, context));
  const first = prove(CTX);
  assert.equal(bitproof.verifyInSet(K, ct, allowed, first, CTX), true);
  assert.ok(first.equals(prove(CTX)));
  const second = prove(MSG);
  const all = [...first.challenges, ...first.responses, ...second.challenges, ...second.responses];
  assert.equal(new Set(all).size, 64);
  // and with a working generator two proofs of one statement share nothing
  const a = bitproof.proveInSet(K, ct, 3n, r, allowed, CTX);
  const b = bitproof.proveInSet(K, ct, 3n, r, allowed, CTX);
  assert.equal(new Set([...a.challenges, ...a.responses, ...b.challenges, ...b.responses]).size, 64);
});

test('randomness: ring signature responses do not point at the signer when the generator is stuck', () => {
  // FINDING: the other members' responses came straight from the generator.  A
  // generator that repeats made them all equal, leaving the signer's response
  // as the odd one out; one that an attacker can predict does the same.  The
  // Python signer derives them from the secret key, as this now does.
  const members = KEYS.slice(0, 5);
  for (const position of [0, 2, 4]) {
    const signature = withRandom(stuck(0x01), () => ring.sign(MSG, members, SECRETS[position], TAG));
    assert.equal(ring.verify(MSG, members, signature, TAG), true);
    assert.equal(new Set(signature.responses).size, 5, `responses repeat: signer ${position} stands out`);
  }
  const sign = (message, position, tag = TAG) => withRandom(stuck(0x01), () => ring.sign(message, members, SECRETS[position], tag));
  const base = sign(MSG, 1);
  assert.ok(base.equals(sign(MSG, 1))); // the generator really is stuck
  // decoy responses depend on the secret key, the message and the tag, not only on the generator
  const decoys = (signature, position) => signature.responses.filter((_, i) => i !== position);
  const seen = [...decoys(base, 1), ...decoys(sign(CTX, 1), 1), ...decoys(sign(MSG, 1, CTX), 1), ...decoys(sign(MSG, 3), 3)];
  assert.equal(new Set(seen).size, 16);
  // someone who knows the generator's output (but not the key) cannot recompute any response
  const guess = withRandom(stuck(0x01), () => group.randomScalar());
  assert.ok(!base.responses.includes(guess));
  // a working generator: two signatures of one message share only the key image
  const one = ring.sign(MSG, members, SECRETS[1], TAG);
  const two = ring.sign(MSG, members, SECRETS[1], TAG);
  assert.ok(one.keyImage.equals(two.keyImage) && one.c0 !== two.c0);
  assert.equal(new Set([...one.responses, ...two.responses]).size, 10);
});

// == 6. the sealed box ===================================================================

const pokContext = (recipient, context, ciphertext) => codec.taggedHash('medivote/kem/pok', recipient.toBytes(), context, ciphertext);

/** A box whose proof is honest for `ciphertext` (so it verifies) whatever the ciphertext is. */
function provenBox(ciphertext, r = group.randomScalar()) {
  return new kem.SealedBox(baseMul(r), ciphertext, sigma.schnorrProve(r, pokContext(K, CTX, ciphertext)));
}

async function failure(promise) {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  return assert.fail('expected a rejection');
}

test('kem: key reuse: a stuck generator still gives every message its own key, and fresh seals share nothing', async () => {
  const sealStuck = (plaintext, context = CTX, recipient = K) => withRandom(stuck(0x01), () => kem.seal(recipient, plaintext, context));
  const a = await sealStuck(utf8('message one'));
  const again = await sealStuck(utf8('message one'));
  assert.ok(a.equals(again)); // the generator really is stuck: same inputs, same box (which reveals nothing new)
  const others = [await sealStuck(utf8('message two')), await sealStuck(utf8('message one'), MSG), await sealStuck(utf8('message one'), CTX, H)];
  assert.equal(new Set([a, ...others].map((box) => box.ephemeral.toHex())).size, 4); // the fixed GCM nonce is never reused under one key
  const fresh = [await kem.seal(K, MSG, CTX), await kem.seal(K, MSG, CTX)];
  assert.notEqual(fresh[0].ephemeral.toHex(), fresh[1].ephemeral.toHex());
  assert.notEqual(toHex(fresh[0].ciphertext), toHex(fresh[1].ciphertext));
  assert.ok(fresh[0].proof.c !== fresh[1].proof.c && fresh[0].proof.s !== fresh[1].proof.s);
});

test('kem: context and recipient binding: a box moved anywhere else fails the public check', async () => {
  const box = await kem.seal(K, MSG, CTX);
  assert.equal(kem.verifyBox(K, box, CTX), true);
  const y = X + 1n;
  for (const [recipient, context] of [[K, MSG], [K, new Uint8Array(0)], [baseMul(y), CTX], [K, Uint8Array.of(...CTX, 0)], [K, CTX.subarray(1)]]) {
    assert.equal(kem.verifyBox(recipient, box, context), false);
  }
  await rejectsCrypto(() => kem.openBox(X, box, MSG), InvalidProof);
  await rejectsCrypto(() => kem.openBox(y, box, CTX), InvalidProof);
  // the same ciphertext re-proved under another ephemeral key passes the public check but not authentication
  const moved = provenBox(box.ciphertext);
  assert.equal(kem.verifyBox(K, moved, CTX), true);
  const error = await failure(kem.openBox(X, moved, CTX));
  assert.ok(error instanceof CryptoError && !(error instanceof InvalidProof));
});

test('kem: no oracle: every authentication failure looks the same, every verification failure looks the same', async () => {
  const box = await kem.seal(K, MSG, CTX);
  const ciphertext = box.ciphertext;
  const flip = (index) => {
    const copy = Uint8Array.from(ciphertext);
    copy[index] ^= 1;
    return copy;
  };
  // proof-carrying boxes that only differ in what is wrong with the ciphertext
  const unauthentic = [
    provenBox(flip(0)), provenBox(flip(ciphertext.length - 1)), provenBox(flip(ciphertext.length - 16)),
    provenBox(ciphertext.subarray(0, 16)), provenBox(new Uint8Array(16)), provenBox(filler(16 + 500, 5)),
    provenBox(ciphertext.subarray(1)), provenBox(Uint8Array.of(...ciphertext, 0)), provenBox(ciphertext),
  ];
  const seen = new Set();
  for (const bad of unauthentic) {
    assert.equal(kem.verifyBox(K, bad, CTX), true);
    for (const error of [await failure(kem.openBox(X, bad, CTX)), await failure(kem.openWithSharedPoint(K, kem.sharedPoint(X, bad), bad, CTX))]) {
      assert.ok(error instanceof CryptoError && !(error instanceof InvalidProof));
      seen.add(`${error.constructor.name}|${error.message}`);
    }
  }
  const wrongShared = await failure(kem.openWithSharedPoint(K, H, box, CTX));
  seen.add(`${wrongShared.constructor.name}|${wrongShared.message}`);
  assert.deepEqual([...seen], ['CryptoError|sealed box failed authentication']);

  // boxes anyone can see are invalid: one error, whatever was changed
  const publicFailures = new Set();
  const tampered = [
    new kem.SealedBox(box.ephemeral, flip(0), box.proof), new kem.SealedBox(box.ephemeral, flip(ciphertext.length - 1), box.proof),
    new kem.SealedBox(box.ephemeral.add(G), ciphertext, box.proof), new kem.SealedBox(box.ephemeral, ciphertext, new sigma.SigmaProof(box.proof.c, 1n)),
    new kem.SealedBox(box.ephemeral, ciphertext.subarray(0, 16), box.proof), new kem.SealedBox(INFINITY, ciphertext, box.proof),
    new kem.SealedBox(box.ephemeral, ciphertext.subarray(0, 15), box.proof), new kem.SealedBox(box.ephemeral, new Uint8Array(kem.MAX_CIPHERTEXT_BYTES + 1), box.proof),
  ];
  for (const bad of tampered) {
    assert.equal(kem.verifyBox(K, bad, CTX), false);
    const error = await failure(kem.openBox(X, bad, CTX));
    assert.ok(error instanceof InvalidProof);
    publicFailures.add(error.message);
    const second = await failure(kem.openWithSharedPoint(K, kem.sharedPoint(X, box), bad, CTX));
    assert.ok(second instanceof InvalidProof);
    publicFailures.add(second.message);
  }
  assert.deepEqual([...publicFailures], ['sealed box failed verification']);
  // no error message carries secret or plaintext material
  assert.ok(!/[0-9a-f]{16}/.test([...seen, ...publicFailures].join()));
});

test('kem: plaintext length shows in the ciphertext length; pad removes it; unpad has one answer per input', async () => {
  for (const size of [0, 1, 15, 16, 17, 100]) {
    const box = await kem.seal(K, filler(size, size), CTX);
    assert.equal(box.ciphertext.length, size + kem.TAG_BYTES); // documented leak: no hidden padding
    assert.deepEqual(await kem.openBox(X, box, CTX), filler(size, size));
  }
  const lengths = new Set();
  for (const size of [0, 1, 50, 126]) {
    const padded = kem.pad(filler(size, 9), 128);
    lengths.add((await kem.seal(K, padded, CTX)).ciphertext.length);
    assert.deepEqual(kem.unpad(padded), filler(size, 9));
    for (let i = 2 + size; i < padded.length; i++) {
      const dirty = Uint8Array.from(padded);
      dirty[i] = 1;
      throwsCrypto(() => kem.unpad(dirty)); // non-zero filler: no second encoding of one plaintext
    }
  }
  assert.deepEqual([...lengths], [144]);
  throwsCrypto(() => kem.pad(filler(127, 1), 128));
  throwsCrypto(() => kem.unpad(Uint8Array.of(0, 3, 1, 2)));
  for (const bad of [new Uint8Array(0), new Uint8Array(1), new Uint8Array(65537), '0000', null, [0, 0]]) throwsCrypto(() => kem.unpad(bad));
  const largest = await kem.seal(K, new Uint8Array(kem.MAX_PLAINTEXT_BYTES), CTX);
  assert.equal(largest.ciphertext.length, kem.MAX_CIPHERTEXT_BYTES);
  await rejectsCrypto(() => kem.seal(K, new Uint8Array(kem.MAX_PLAINTEXT_BYTES + 1), CTX));
});

// == 7. robustness against hostile input ==================================================

test('bitproof: a proof the decoder would refuse cannot be encoded', () => {
  const one = group.scalarToHex(1n);
  assert.deepEqual(new bitproof.SetMembershipProof([1n], [1n]).toObj(), { c: [one], s: [one] });
  const unencodable = [[[], []], [[1n], [1n, 2n]], [[1n, 2n], [1n]], [Array(17).fill(1n), Array(17).fill(1n)], [[N], [1n]], [[1n], [-1n]],
    [[1], [1n]], ['ab', 'cd'], [null, null]];
  for (const [challenges, responses] of unencodable) {
    throwsCrypto(() => new bitproof.SetMembershipProof(challenges, responses).toObj());
  }
});

test('forged objects: something that only inherits from a class is not an instance of it', async () => {
  const proof = sigma.schnorrProve(X, CTX);
  const [ct, r] = elgamal.encrypt(K, 1n, 5n);
  const bit = bitproof.proveBit(K, ct, 1n, r, CTX);
  const box = await kem.seal(K, MSG, CTX);
  const fakeCts = [Object.create(elgamal.Ciphertext.prototype), Object.assign(Object.create(elgamal.Ciphertext.prototype), { a: G, b: null }),
    Object.assign(Object.create(elgamal.Ciphertext.prototype), { a: { isInfinity: false }, b: { isInfinity: false } })];
  for (const fake of fakeCts) {
    assert.equal(bitproof.verifyBit(K, fake, bit, CTX), false);
    assert.equal(bitproof.verifyInSet(K, fake, [0n, 1n], bit, CTX), false);
    assert.equal(bitproof.verifyInSetBatch([[K, fake, [0n, 1n], bit, CTX]]), false);
    throwsCrypto(() => bitproof.proveBit(K, fake, 1n, r, CTX));
    throwsCrypto(() => elgamal.decryptPoint(X, fake));
    throwsCrypto(() => elgamal.rerandomize(K, fake, 5n));
    throwsCrypto(() => elgamal.sumCiphertexts([ct, fake]));
    assert.equal(ct.equals(fake), false);
  }
  const fakeBoxes = [Object.create(kem.SealedBox.prototype), Object.assign(Object.create(kem.SealedBox.prototype), { ephemeral: box.ephemeral, proof }),
    // (Object.assign cannot write `ciphertext`: the prototype has only a getter for it.  An own property shadows the getter.)
    Object.create(kem.SealedBox.prototype, {
      ephemeral: { value: box.ephemeral, enumerable: true },
      proof: { value: box.proof, enumerable: true },
      ciphertext: { value: box.ciphertext, enumerable: true },
    })];
  for (const fake of fakeBoxes) {
    assert.equal(kem.verifyBox(K, fake, CTX), false);
    assert.equal(box.equals(fake), false);
    throwsCrypto(() => kem.sharedPoint(X, fake));
    await rejectsCrypto(() => kem.openBox(X, fake, CTX), InvalidProof);
    await rejectsCrypto(() => kem.openWithSharedPoint(K, G, fake, CTX), InvalidProof);
  }
  assert.equal(sigma.schnorrVerify(K, Object.create(sigma.SigmaProof.prototype), CTX), false);
  assert.equal(ring.verify(MSG, KEYS.slice(0, 2), Object.create(ring.RingSignature.prototype), TAG), false);
  assert.equal(Point.isPoint(Object.create(Point.prototype)), false);
  assert.equal(G.equals(Object.create(Point.prototype)), false);
  // the checks the modules use: true for what a constructor made, false for everything that only looks like it
  const genuine = [[sigma.SigmaProof.isSigmaProof, proof], [elgamal.Ciphertext.isCiphertext, ct], [ring.RingSignature.isRingSignature, ring.sign(MSG, KEYS.slice(0, 2), SECRETS[0], TAG)],
    [bitproof.SetMembershipProof.isSetMembershipProof, bit], [kem.SealedBox.isSealedBox, box], [(value) => Point.isPoint(value), G]];
  for (const [is, real] of genuine) {
    assert.equal(is(real), true);
    const lookalikes = [Object.create(Object.getPrototypeOf(real)), new Proxy(real, {}), { ...real }, JSON.parse(JSON.stringify({ a: 1 })), null, undefined, 1n, 'x'];
    for (const fake of lookalikes) assert.equal(is(fake), false);
  }
});

test('forged objects: look-alike points, getters that change their answer and proxies never reach the arithmetic', async () => {
  const proof = sigma.schnorrProve(X, CTX);
  const dleq = sigma.dleqProve(X, G, H, CTX);
  const [ct, r] = elgamal.encrypt(K, 1n, 5n);
  const bit = bitproof.proveBit(K, ct, 1n, r, CTX);
  const members = KEYS.slice(0, 3);
  const signature = ring.sign(MSG, members, SECRETS[1], TAG);
  const box = await kem.seal(K, MSG, CTX);

  // things that answer like a point: a bare object, parsed JSON, an object inheriting from Point, a proxy of a real point
  const pointLike = (real) => [
    { isInfinity: false, toBytes: () => real.toBytes(), toHex: () => real.toHex(), mul: (k) => real.mul(k), equals: () => true, _aff: () => [real.x, real.y], x: real.x, y: real.y },
    JSON.parse(JSON.stringify({ x: real.x.toString(), y: real.y.toString(), isInfinity: false })),
    Object.create(Point.prototype, { isInfinity: { value: false }, toBytes: { value: () => real.toBytes() }, _aff: { value: () => [real.x, real.y] } }),
    new Proxy(real, {}),
    real.toHex(), real.toBytes(), [real.x, real.y],
  ];
  for (const fake of pointLike(K)) {
    assert.equal(Point.isPoint(fake), false);
    assert.equal(sigma.schnorrVerify(fake, proof, CTX), false);
    assert.equal(sigma.schnorrVerify(K, proof, CTX, fake), false);
    assert.equal(sigma.dleqVerify(G, fake, H, H.mul(X), dleq, CTX), false);
    assert.equal(sigma.dleqVerify(fake, K, H, H.mul(X), dleq, CTX), false);
    assert.equal(bitproof.verifyBit(fake, ct, bit, CTX), false);
    assert.equal(kem.verifyBox(fake, box, CTX), false);
    assert.equal(ring.verify(MSG, [fake, members[1], members[2]], signature, TAG), false);
    assert.equal(ring.verify(MSG, members, new ring.RingSignature(fake, signature.c0, signature.responses), TAG), false);
    assert.equal(kem.verifyBox(K, new kem.SealedBox(fake, box.ciphertext, box.proof), CTX), false);
    throwsCrypto(() => new elgamal.Ciphertext(fake, G));
    throwsCrypto(() => new elgamal.Ciphertext(G, fake));
    throwsCrypto(() => elgamal.encrypt(fake, 1n, 5n));
    throwsCrypto(() => sigma.schnorrProve(X, CTX, fake));
    throwsCrypto(() => sigma.dleqProve(X, G, fake, CTX));
    throwsCrypto(() => ring.sign(MSG, [fake, members[1]], SECRETS[1], TAG));
    throwsCrypto(() => group.multiMul([[1n, fake]]));
    throwsCrypto(() => elgamal.solveDlog(fake, 10n));
    await rejectsCrypto(() => kem.seal(fake, MSG, CTX));
    await rejectsCrypto(() => kem.openWithSharedPoint(K, fake, box, CTX));
    assert.equal(K.equals(fake), false);
    assert.throws(() => G.add(fake), TypeError);
  }

  // a scalar that changes between the range check and its use: valid when first read, the true value later
  const flipping = (first, later) => {
    let reads = 0;
    return { get: () => (reads++ === 0 ? first : later), enumerable: true };
  };
  const shifty = Object.create(sigma.SigmaProof.prototype, { c: flipping(1n, proof.c), s: flipping(1n, proof.s) });
  assert.equal(sigma.schnorrVerify(K, shifty, CTX), false);
  const shiftyBox = Object.create(kem.SealedBox.prototype, { ephemeral: { value: box.ephemeral }, proof: { value: box.proof }, ciphertext: { get: () => box.ciphertext } });
  assert.equal(kem.verifyBox(K, shiftyBox, CTX), false);
  // a genuine box whose subclass answers `ciphertext` differently every time: the private bytes are what count
  let asked = 0;
  class Shifty extends kem.SealedBox {
    get ciphertext() {
      asked += 1;
      return asked % 2 ? new Uint8Array(40) : super.ciphertext;
    }
  }
  const subclassed = new Shifty(box.ephemeral, box.ciphertext, box.proof);
  assert.equal(kem.verifyBox(K, subclassed, CTX), true);
  assert.deepEqual(await kem.openBox(X, subclassed, CTX), MSG);
  assert.deepEqual(await kem.openWithSharedPoint(K, kem.sharedPoint(X, subclassed), subclassed, CTX), MSG);
  assert.equal(asked, 0);
  // a subclass cannot add or replace the fields either: the base constructor froze the object
  assert.throws(() => new (class extends sigma.SigmaProof { c = 5n; })(1n, 2n), TypeError);
  // a ring signature subclass that claims to be well formed is not believed
  class Liar extends ring.RingSignature {
    _wellFormed() {
      return true;
    }
  }
  for (const liar of [new Liar(INFINITY, signature.c0, signature.responses), new Liar(signature.keyImage, 0n, signature.responses),
    new Liar(signature.keyImage, signature.c0 + N, signature.responses), new Liar(signature.keyImage, signature.c0, [1, 2, 3])]) {
    assert.equal(ring.verify(MSG, members, liar, TAG), false);
    throwsCrypto(() => liar.toObj());
  }
  assert.equal(ring.verify(MSG, members, new Liar(signature.keyImage, signature.c0, signature.responses), TAG), true);

  // byte arrays: only a real Uint8Array is bytes
  const realBytes = Uint8Array.from(CTX);
  const fakeBytes = [Object.create(Uint8Array.prototype), new Proxy(realBytes, {}), { length: 3, 0: 1, 1: 2, 2: 3 }, Array.from(CTX), CTX.buffer, new Uint16Array(4), new Uint8ClampedArray(4),
    new DataView(new ArrayBuffer(4)), Object.assign(Object.create(null), { [Symbol.toStringTag]: 'Uint8Array', length: 3 }), 'abc'];
  for (const fake of fakeBytes) {
    assert.equal(hash.isBytes(fake), false);
    assert.throws(() => hash.sha256(fake), EncodingError);
    assert.throws(() => hash.sha512(fake), EncodingError);
    assert.throws(() => codec.toHex(fake), EncodingError);
    assert.throws(() => codec.taggedHash('t', fake), EncodingError);
    assert.throws(() => codec.canonicalLoads(fake), EncodingError);
    assert.throws(() => hash.concatBytes(realBytes, fake), EncodingError);
    assert.equal(hash.bytesEqual(fake, fake), false);
    throwsCrypto(() => Point.fromBytes(fake));
    throwsCrypto(() => group.scalarFromBytes(fake));
    throwsCrypto(() => sigma.schnorrProve(X, fake));
    assert.equal(sigma.schnorrVerify(K, proof, fake), false);
    assert.equal(sigma.dleqVerify(G, K, H, H.mul(X), dleq, fake), false);
    assert.equal(bitproof.verifyBit(K, ct, bit, fake), false);
    assert.equal(ring.verify(fake, members, signature, TAG), false);
    assert.equal(ring.verify(MSG, members, signature, fake), false);
    assert.equal(kem.verifyBox(K, box, fake), false);
    assert.equal(kem.verifyBox(K, new kem.SealedBox(box.ephemeral, fake, box.proof), CTX), false);
    throwsCrypto(() => ring.sign(fake, members, SECRETS[1], TAG));
    throwsCrypto(() => kem.unpad(fake));
    await rejectsCrypto(() => kem.seal(K, fake, CTX));
    await rejectsCrypto(() => kem.seal(K, MSG, fake));
  }
  // a Buffer and a view into a larger buffer are real bytes
  assert.equal(hash.isBytes(Buffer.from(CTX)), true);
  assert.equal(sigma.schnorrVerify(K, proof, Buffer.from(CTX)), true);
  // so is a Uint8Array from another realm (an iframe, a worker's message): it fails `instanceof` but is the real thing
  const foreign = runInNewContext('new Uint8Array(a)', { a: Array.from(CTX) });
  assert.ok(!(foreign instanceof Uint8Array) && hash.isBytes(foreign));
  assert.equal(toHex(hash.sha256(foreign)), toHex(hash.sha256(CTX)));
  assert.equal(sigma.schnorrVerify(K, proof, foreign), true);
  assert.equal(ring.verify(MSG, members, signature, runInNewContext('new Uint8Array(a)', { a: Array.from(TAG) })), true);
  // while a typed array from another realm that is not a Uint8Array stays refused
  assert.equal(hash.isBytes(runInNewContext('new Uint16Array(4)')), false);

  // scalars: only a primitive BigInt; a boxed one, a Number or text is refused even when its value is right
  for (const fake of [Object(proof.s), Number(proof.s), proof.s.toString(), `0x${proof.s.toString(16)}`, { valueOf: () => proof.s }, [proof.s]]) {
    assert.equal(sigma.schnorrVerify(K, new sigma.SigmaProof(proof.c, fake), CTX), false);
    assert.equal(sigma.schnorrVerify(K, new sigma.SigmaProof(fake, proof.s), CTX), false);
    throwsCrypto(() => group.scalarToBytes(fake));
    throwsCrypto(() => sigma.schnorrProve(fake, CTX));
    throwsCrypto(() => elgamal.encrypt(K, fake, 5n));
    throwsCrypto(() => elgamal.encrypt(K, 1n, fake));
    assert.throws(() => G.mul(fake), TypeError);
  }
});

test('sigma: a context that is not bytes is a CryptoError when proving and false when verifying', () => {
  const proof = sigma.schnorrProve(X, CTX);
  const dleq = sigma.dleqProve(X, G, H, CTX);
  for (const bad of ['review/context', Array.from(CTX), CTX.buffer, null, undefined, 5, new Uint16Array(4)]) {
    throwsCrypto(() => sigma.schnorrProve(X, bad));
    throwsCrypto(() => sigma.dleqProve(X, G, H, bad));
    assert.equal(sigma.schnorrVerify(K, proof, bad), false);
    assert.equal(sigma.dleqVerify(G, K, H, H.mul(X), dleq, bad), false);
  }
  for (const badTag of [5, null, undefined, CTX, ['t'], {}, Symbol('t')]) {
    throwsCrypto(() => group.hashToScalar(badTag, CTX));
    throwsCrypto(() => group.hashToPoint(badTag, CTX));
    throwsCrypto(() => sigma.challenge(badTag, CTX));
    throwsCrypto(() => sigma.deriveNonce(X, badTag, CTX));
  }
});

test('fuzz: every exported function, given hostile values in every position, answers or throws a package error', async () => {
  const proof = sigma.schnorrProve(X, CTX);
  const dleq = sigma.dleqProve(X, G, H, CTX);
  const members = KEYS.slice(0, 3);
  const signature = ring.sign(MSG, members, SECRETS[1], TAG);
  const [ct, r] = elgamal.encrypt(K, 1n, 77n);
  const bit = bitproof.proveBit(K, ct, 1n, r, CTX);
  const box = await kem.seal(K, MSG, CTX);
  const shared = kem.sharedPoint(X, box);
  const hex64 = group.scalarToHex(5n);
  const sparse = [];
  sparse[3] = 1n;
  const cyclic = {};
  cyclic.self = cyclic;

  const zoo = [
    undefined, null, true, false, 0, 1, -1, 1.5, NaN, Infinity, 2 ** 53, 16, 0n, 1n, -1n, N, N + 1n, 2n ** 300n,
    '', 'abc', hex64, hex64.toUpperCase(), G.toHex(), '\ud800', '00'.repeat(33), new String('ab'), new Number(1), Object(1n),
    [], [1n], [1n, 2n, 3n], [[1n, G]], [G], [ct], [0n, 1n], sparse, { length: 3 }, { length: 2 ** 32 }, {}, cyclic, Object.create(null),
    { c: hex64, s: hex64 }, { a: G.toHex(), b: G.toHex() }, new Uint8Array(0), new Uint8Array(32), new Uint8Array(33), CTX,
    new Uint8Array(70000), new Uint16Array(4), new ArrayBuffer(8), new DataView(new ArrayBuffer(8)), Buffer.alloc(3),
    G, H, INFINITY, ct, proof, signature, bit, box, new elgamal.Ciphertext(INFINITY, INFINITY),
    Object.create(Point.prototype), Object.create(elgamal.Ciphertext.prototype), Object.create(sigma.SigmaProof.prototype),
    Object.assign(Object.create(elgamal.Ciphertext.prototype), { a: G, b: null }),
    Object.assign(Object.create(kem.SealedBox.prototype), { ephemeral: G, proof }),
    Object.assign(Object.create(ring.RingSignature.prototype), { keyImage: G, c0: 1n, responses: [1n, 1n, 1n] }),
    Object.assign(Object.create(bitproof.SetMembershipProof.prototype), { challenges: [1n, 1n], responses: [1n, 1n] }),
    new sigma.SigmaProof('x', null), new ring.RingSignature(1, 2, 3), new bitproof.SetMembershipProof('ab', 5), new kem.SealedBox(1, 2, 3),
    () => 1, Symbol('s'), new Date(0), new Map(), new Set([1n]), /x/, new Error('x'), Promise.resolve(1),
  ];

  const VERIFY = 'verify'; // must return a boolean and never throw
  const LAW = 'law'; // documented: a wrong operand type in the group law is a TypeError (as in Python)
  const table = [
    ['codec.canonicalBytes', codec.canonicalBytes, [{ a: 1 }]],
    ['codec.canonicalLoads', codec.canonicalLoads, [utf8('{"a":1}'), 100]],
    ['codec.taggedHash', codec.taggedHash, ['t', CTX, CTX]],
    ['codec.hashObj', codec.hashObj, ['t', { a: 1 }]],
    ['codec.toHex', codec.toHex, [CTX]],
    ['codec.fromHex', codec.fromHex, ['00ff', 2]],
    ['codec.isPlainObject', codec.isPlainObject, [{}]],
    ['codec.hasExactKeys', codec.hasExactKeys, [{ a: 1 }, ['a']]],
    ['hash.sha256', hash.sha256, [CTX]],
    ['hash.sha512', hash.sha512, [CTX]],
    ['hash.concatBytes', hash.concatBytes, [CTX, CTX]],
    ['hash.bytesEqual', hash.bytesEqual, [CTX, CTX]],
    ['hash.isWellFormed', hash.isWellFormed, ['a']],
    ['hash.utf8', hash.utf8, ['a']],
    ['hash.isBytes', hash.isBytes, [CTX]],
    ['Point.fromBytes', (data) => Point.fromBytes(data), [G.toBytes()]],
    ['Point.fromHex', (hex) => Point.fromHex(hex), [G.toHex()]],
    ['new Point', (x, y) => new Point(x, y), [G.x, G.y]],
    ['Point.isPoint', (value) => Point.isPoint(value), [G]],
    ['point.add', (other) => G.add(other), [H], LAW],
    ['point.sub', (other) => G.sub(other), [H], LAW],
    ['point.mul', (k) => H.mul(k), [5n], LAW],
    ['point.equals', (other) => G.equals(other), [G]],
    ['group.baseMul', group.baseMul, [5n], LAW],
    ['group.multiMul', group.multiMul, [[[1n, G], [2n, H]]]],
    ['group.multiMul pair', (k, point) => group.multiMul([[k, point]]), [2n, H]],
    ['group.scalarToBytes', group.scalarToBytes, [5n]],
    ['group.scalarFromBytes', group.scalarFromBytes, [group.scalarToBytes(5n), false]],
    ['group.scalarToHex', group.scalarToHex, [5n]],
    ['group.scalarFromHex', group.scalarFromHex, [hex64, false]],
    ['group.randomBytes', group.randomBytes, [8]],
    ['group.scalarInv', group.scalarInv, [5n]],
    ['group.hashToScalar', group.hashToScalar, ['t', CTX]],
    ['group.hashToPoint', group.hashToPoint, ['t', CTX]],
    ['group.modN', group.modN, [5n]],
    ['sigma.challenge', sigma.challenge, ['t', CTX]],
    ['sigma.deriveNonce', sigma.deriveNonce, [5n, 't', CTX]],
    ['SigmaProof.fromDict', (data) => sigma.SigmaProof.fromDict(data), [proof.toDict()]],
    ['SigmaProof.toDict', (c, s) => new sigma.SigmaProof(c, s).toDict(), [1n, 2n]],
    ['SigmaProof.equals', (other) => proof.equals(other), [proof]],
    ['sigma.schnorrProve', sigma.schnorrProve, [X, CTX, G]],
    ['sigma.schnorrVerify', sigma.schnorrVerify, [K, proof, CTX, G], VERIFY],
    ['sigma.schnorrVerify scalars', (c, s) => sigma.schnorrVerify(K, new sigma.SigmaProof(c, s), CTX), [proof.c, proof.s], VERIFY],
    ['sigma.dleqProve', sigma.dleqProve, [X, G, H, CTX]],
    ['sigma.dleqVerify', sigma.dleqVerify, [G, K, H, H.mul(X), dleq, CTX], VERIFY],
    ['ring.checkRing', ring.checkRing, [members]],
    ['ring.ringDigest', ring.ringDigest, [members]],
    ['ring.linkBase', ring.linkBase, [TAG]],
    ['ring.keyImage', ring.keyImage, [X, TAG]],
    ['RingSignature.fromObj', (obj, size) => ring.RingSignature.fromObj(obj, size), [signature.toObj(), 3]],
    ['RingSignature.fromObj fields', (c0, image, s) => ring.RingSignature.fromObj({ c0, key_image: image, s }), [hex64, G.toHex(), [hex64]]],
    ['RingSignature.toObj', (image, c0, s) => new ring.RingSignature(image, c0, s).toObj(), [signature.keyImage, signature.c0, signature.responses]],
    ['RingSignature.equals', (other) => signature.equals(other), [signature]],
    ['ring.sign', ring.sign, [MSG, members, SECRETS[1], TAG]],
    ['ring.verify', ring.verify, [MSG, members, signature, TAG], VERIFY],
    ['ring.verify member', (member) => ring.verify(MSG, [members[0], member, members[2]], signature, TAG), [members[1]], VERIFY],
    ['ring.verify parts', (image, c0, s) => ring.verify(MSG, members, new ring.RingSignature(image, c0, s), TAG),
      [signature.keyImage, signature.c0, signature.responses], VERIFY],
    ['ring.verify response', (s) => ring.verify(MSG, members, new ring.RingSignature(signature.keyImage, signature.c0, [signature.responses[0], s, signature.responses[2]]), TAG),
      [signature.responses[1]], VERIFY],
    ['Ciphertext.fromObj', (obj) => elgamal.Ciphertext.fromObj(obj), [ct.toObj()]],
    ['Ciphertext.fromObj fields', (a, b) => elgamal.Ciphertext.fromObj({ a, b }), [G.toHex(), H.toHex()]],
    ['new Ciphertext', (a, b) => new elgamal.Ciphertext(a, b).toObj(), [ct.a, ct.b]],
    ['ciphertext.add', (other) => ct.add(other), [ct], LAW],
    ['ciphertext.sub', (other) => ct.sub(other), [ct], LAW],
    ['ciphertext.scale', (k) => ct.scale(k), [2n]],
    ['ciphertext.equals', (other) => ct.equals(other), [ct]],
    ['elgamal.encrypt', elgamal.encrypt, [K, 1n, 5n]],
    ['elgamal.rerandomize', elgamal.rerandomize, [K, ct, 5n]],
    ['elgamal.decryptPoint', elgamal.decryptPoint, [X, ct]],
    ['elgamal.decrypt', elgamal.decrypt, [X, ct, 10n]],
    ['elgamal.sumCiphertexts', elgamal.sumCiphertexts, [[ct, ct]]],
    ['elgamal.solveDlog', elgamal.solveDlog, [G.mul(7n), 10n]],
    ['SetMembershipProof.fromObj', (obj, size) => bitproof.SetMembershipProof.fromObj(obj, size), [bit.toObj(), 2]],
    ['SetMembershipProof.fromObj fields', (c, s) => bitproof.SetMembershipProof.fromObj({ c, s }), [[hex64], [hex64]]],
    ['SetMembershipProof.toObj', (c, s) => new bitproof.SetMembershipProof(c, s).toObj(), [bit.challenges, bit.responses]],
    ['SetMembershipProof.equals', (other) => bit.equals(other), [bit]],
    ['bitproof.proveInSet', bitproof.proveInSet, [K, ct, 1n, r, [0n, 1n], CTX]],
    ['bitproof.verifyInSet', bitproof.verifyInSet, [K, ct, [0n, 1n], bit, CTX], VERIFY],
    ['bitproof.verifyInSet scalars', (c, s) => bitproof.verifyBit(K, ct, new bitproof.SetMembershipProof([c, bit.challenges[1]], [s, bit.responses[1]]), CTX),
      [bit.challenges[0], bit.responses[0]], VERIFY],
    ['bitproof.verifyInSet allowed', (v) => bitproof.verifyInSet(K, ct, [v, 1n], bit, CTX), [0n], VERIFY],
    ['bitproof.proveBit', bitproof.proveBit, [K, ct, 1n, r, CTX]],
    ['bitproof.verifyBit', bitproof.verifyBit, [K, ct, bit, CTX], VERIFY],
    ['bitproof.verifyInSetBatch', bitproof.verifyInSetBatch, [[[K, ct, [0n, 1n], bit, CTX]]], VERIFY],
    ['bitproof.verifyInSetBatch item', (...item) => bitproof.verifyInSetBatch([item]), [K, ct, [0n, 1n], bit, CTX], VERIFY],
    ['SealedBox.fromObj', (obj, limit) => kem.SealedBox.fromObj(obj, limit), [box.toObj(), 100]],
    ['SealedBox.fromObj fields', (c, e, p) => kem.SealedBox.fromObj({ ct: c, ephemeral: e, proof: p }), ['00'.repeat(16), G.toHex(), proof.toDict()]],
    ['SealedBox.toObj', (e, c, p) => new kem.SealedBox(e, c, p).toObj(), [box.ephemeral, box.ciphertext, box.proof]],
    ['SealedBox.equals', (other) => box.equals(other), [box]],
    ['kem.seal', kem.seal, [K, MSG, CTX]],
    ['kem.verifyBox', kem.verifyBox, [K, box, CTX], VERIFY],
    ['kem.verifyBox parts', (e, c, p) => kem.verifyBox(K, new kem.SealedBox(e, c, p), CTX), [box.ephemeral, box.ciphertext, box.proof], VERIFY],
    ['kem.sharedPoint', kem.sharedPoint, [X, box]],
    ['kem.openWithSharedPoint', kem.openWithSharedPoint, [K, shared, box, CTX]],
    ['kem.openBox', kem.openBox, [X, box, CTX]],
    ['kem.openBox parts', (e, c, p) => kem.openBox(X, new kem.SealedBox(e, c, p), CTX), [box.ephemeral, box.ciphertext, box.proof]],
    ['kem.pad', kem.pad, [MSG, 64]],
    ['kem.unpad', kem.unpad, [kem.pad(MSG, 64)]],
  ];

  const problems = [];
  let calls = 0;
  for (const [name, fn, baseline, kind] of table) {
    // the baseline itself must work, or the table is wrong
    const ok = await fn(...baseline);
    if (kind === VERIFY) assert.equal(ok, true, `${name} baseline`);
    for (let position = 0; position < baseline.length; position++) {
      for (let z = 0; z < zoo.length; z++) {
        const args = Array.from(baseline);
        args[position] = zoo[z];
        calls += 1;
        let outcome;
        try {
          const result = await fn(...args);
          outcome = kind === VERIFY && typeof result !== 'boolean' ? `returned ${typeof result}` : null;
        } catch (error) {
          if (error instanceof MediVoteError && kind !== VERIFY) outcome = null;
          else if (kind === LAW && error instanceof TypeError && /Point|BigInt|Ciphertext/.test(error.message)) outcome = null;
          else outcome = `threw ${error?.constructor?.name}: ${String(error?.message).slice(0, 90)}`;
        }
        if (outcome !== null) problems.push(`${name} argument ${position} = zoo[${z}] (${describe(zoo[z])}): ${outcome}`);
      }
    }
  }
  assert.ok(calls > 5000);
  assert.deepEqual(problems.slice(0, 40), [], `${problems.length} hostile calls misbehaved`);
});

function describe(value) {
  try {
    if (typeof value === 'bigint') return `${value.toString(16).slice(0, 12)}n`;
    if (typeof value === 'string') return JSON.stringify(value.slice(0, 16));
    if (typeof value === 'object' && value !== null) return Object.getPrototypeOf(value)?.constructor?.name ?? 'null-prototype object';
    return String(value);
  } catch {
    return typeof value;
  }
}
