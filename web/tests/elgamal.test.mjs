// Exponential ElGamal: correctness, homomorphism, encoding and rejections.
// A port of tests/unit/test_elgamal.py and tests/unit/test_dlog.py.

import assert from 'node:assert/strict';
import test from 'node:test';

import { canonicalBytes, canonicalLoads } from '../js/medivote/codec.mjs';
import {
  Ciphertext,
  MAX_DLOG_VALUE,
  decrypt,
  decryptPoint,
  encrypt,
  rerandomize,
  solveDlog,
  sumCiphertexts,
} from '../js/medivote/elgamal.mjs';
import { InvalidPoint } from '../js/medivote/errors.mjs';
import { G, INFINITY, N, Point, randomScalar } from '../js/medivote/group.mjs';
import { assertPointEqual, throwsCrypto } from './helpers.mjs';

const SECRET = randomScalar();
const KEY = G.mul(SECRET);

const ctEqual = (actual, expected) => assert.ok(actual.equals(expected), 'ciphertexts differ');
const sum = (values) => values.reduce((total, value) => total + value, 0n);

test('encrypt matches the definition and decrypts', () => {
  for (const message of [0n, 1n, 2n, 7n, 1000n, 65537n]) {
    const [ct, r] = encrypt(KEY, message);
    assert.ok(typeof r === 'bigint' && r >= 1n && r < N);
    assertPointEqual(ct.a, G.mul(r));
    assertPointEqual(ct.b, G.mul(message).add(KEY.mul(r)));
    assertPointEqual(decryptPoint(SECRET, ct), G.mul(message));
    assert.equal(decrypt(SECRET, ct, 70000n), message);
  }
});

test('zero decrypts to infinity and to zero', () => {
  const [ct] = encrypt(KEY, 0n);
  assertPointEqual(decryptPoint(SECRET, ct), INFINITY);
  assert.equal(decrypt(SECRET, ct, 0n), 0n);
  assert.ok(!ct.a.isInfinity && !ct.b.isInfinity);
});

test('explicit randomness is used and reduced', () => {
  const r = randomScalar();
  const [ct, used] = encrypt(KEY, 5n, r);
  assert.equal(used, r);
  ctEqual(ct, new Ciphertext(G.mul(r), G.mul(5n).add(KEY.mul(r))));
  for (const randomness of [r, r + N, r - N]) {
    const [again, usedAgain] = encrypt(KEY, 5n, randomness);
    ctEqual(again, ct);
    assert.equal(usedAgain, r);
  }
  ctEqual(encrypt(KEY, 5n, 1n)[0], new Ciphertext(G, G.mul(5n).add(KEY)));
});

test('fresh randomness differs every time', () => {
  const [first, r1] = encrypt(KEY, 1n);
  const [second, r2] = encrypt(KEY, 1n);
  assert.ok(r1 !== r2 && !first.equals(second));
  assert.ok(!first.a.equals(second.a) && !first.b.equals(second.b));
  const [third] = encrypt(KEY, 1n, null);
  const [fourth] = encrypt(KEY, 1n, undefined);
  assert.ok(!third.equals(fourth));
});

test('the message is reduced modulo the order', () => {
  const r = randomScalar();
  ctEqual(encrypt(KEY, -1n, r)[0], encrypt(KEY, N - 1n, r)[0]);
  ctEqual(encrypt(KEY, N + 5n, r)[0], encrypt(KEY, 5n, r)[0]);
  ctEqual(encrypt(KEY, 5n - 3n * N, r)[0], encrypt(KEY, 5n, r)[0]);
  ctEqual(encrypt(KEY, 2n ** 300n + 1n, r)[0], encrypt(KEY, (2n ** 300n + 1n) % N, r)[0]);
  assert.equal(decrypt(SECRET, encrypt(KEY, N + 5n)[0], 10n), 5n);
  const [ct] = encrypt(KEY, -3n);
  assertPointEqual(decryptPoint(SECRET, ct), G.mul(3n).neg());
  throwsCrypto(() => decrypt(SECRET, ct, 1000n)); // a negative message is not in [0, max]
});

test('sums and differences', () => {
  const [c5, r5] = encrypt(KEY, 5n);
  const [c9, r9] = encrypt(KEY, 9n);
  assert.equal(decrypt(SECRET, c5.add(c9), 100n), 14n);
  assert.equal(decrypt(SECRET, c9.sub(c5), 100n), 4n);
  assert.equal(decrypt(SECRET, c5.add(c5).add(c9), 100n), 19n);
  // The randomness adds up the same way, which is what proofs about sums rely on.
  ctEqual(c5.add(c9), encrypt(KEY, 14n, r5 + r9)[0]);
  ctEqual(c9.sub(c5), encrypt(KEY, 4n, r9 - r5)[0]);
  ctEqual(c5.sub(c9), encrypt(KEY, -4n, r5 - r9)[0]);
  ctEqual(c5.add(c9), c9.add(c5));
  ctEqual(c5.add(c9).sub(c9), c5);
  throwsCrypto(() => decrypt(SECRET, c5.sub(c9), 100n)); // 5 - 9 is negative
});

test('negative messages cancel in sums', () => {
  const [minus3] = encrypt(KEY, -3n);
  const [plus5] = encrypt(KEY, 5n);
  assert.equal(decrypt(SECRET, minus3.add(plus5), 10n), 2n);
  const belowZero = plus5.add(minus3).add(minus3);
  assertPointEqual(decryptPoint(SECRET, belowZero), G.neg());
  throwsCrypto(() => decrypt(SECRET, belowZero, 10n));
  assert.equal(decrypt(SECRET, minus3.neg(), 10n), 3n);
});

test('negation', () => {
  const [ct, r] = encrypt(KEY, 6n);
  ctEqual(ct.neg(), new Ciphertext(ct.a.neg(), ct.b.neg()));
  ctEqual(ct.neg(), encrypt(KEY, -6n, -r)[0]);
  ctEqual(ct.neg().neg(), ct);
  assertPointEqual(decryptPoint(SECRET, ct.neg()), G.mul(6n).neg());
  assertPointEqual(decryptPoint(SECRET, ct.add(ct.neg())), INFINITY);
  const [total] = encrypt(KEY, 10n);
  assert.equal(decrypt(SECRET, total.add(ct.neg()), 10n), 4n);
});

test('scaling', () => {
  const [ct, r] = encrypt(KEY, 7n);
  assert.equal(decrypt(SECRET, ct.scale(3n), 100n), 21n);
  ctEqual(ct.scale(3n), ct.add(ct).add(ct));
  ctEqual(ct.scale(3n), encrypt(KEY, 21n, 3n * r)[0]);
  ctEqual(ct.scale(1n), ct);
  ctEqual(ct.scale(-1n), ct.neg());
  ctEqual(ct.scale(N + 2n), ct.add(ct));
  assertPointEqual(decryptPoint(SECRET, ct.scale(-2n)), G.mul(14n).neg());
  ctEqual(ct.scale(0n), new Ciphertext(INFINITY, INFINITY));
  assert.equal(decrypt(SECRET, ct.scale(0n), 5n), 0n);
  for (const bad of [true, 1, 1.5, '2', null, undefined]) throwsCrypto(() => ct.scale(bad));
});

test('linear combination of bits', () => {
  // The shape the ballot proofs use: x + y - z.
  for (const [x, y, z] of [[0n, 0n, 0n], [1n, 0n, 0n], [1n, 1n, 1n], [0n, 1n, 0n], [1n, 1n, 0n], [0n, 0n, 1n]]) {
    const [cx, rx] = encrypt(KEY, x);
    const [cy, ry] = encrypt(KEY, y);
    const [cz, rz] = encrypt(KEY, z);
    const combined = cx.add(cy).sub(cz);
    // rx + ry - rz is zero modulo N with negligible probability
    ctEqual(combined, encrypt(KEY, x + y - z, rx + ry - rz)[0]);
    assertPointEqual(decryptPoint(SECRET, combined), G.mul(x + y - z));
  }
});

test('sumCiphertexts', () => {
  const messages = [0n, 1n, 1n, 0n, 1n, 5n, 40n];
  const pairs = messages.map((m) => encrypt(KEY, m));
  const cts = pairs.map(([ct]) => ct);
  const total = sumCiphertexts(cts);
  assert.equal(decrypt(SECRET, total, 100n), sum(messages));
  ctEqual(total, encrypt(KEY, sum(messages), sum(pairs.map(([, r]) => r)))[0]);
  let expected = cts[0];
  for (const ct of cts.slice(1)) expected = expected.add(ct);
  ctEqual(total, expected);
  ctEqual(sumCiphertexts(cts[Symbol.iterator]()), total); // any iterable, consumed once
  ctEqual(sumCiphertexts(new Set(cts)), total);
  ctEqual(sumCiphertexts((function* () { yield* cts; })()), total);
  ctEqual(sumCiphertexts([cts[0]]), cts[0]);
});

test('sumCiphertexts rejects empty and foreign items', () => {
  for (const empty of [[], new Set(), [][Symbol.iterator](), null, undefined, 5, {}]) {
    throwsCrypto(() => sumCiphertexts(empty));
  }
  const [ct] = encrypt(KEY, 1n);
  for (const bad of [[ct, null], [G], [ct, [ct.a, ct.b]], [ct.toObj()], [ct, { a: ct.a, b: ct.b }], [undefined]]) {
    throwsCrypto(() => sumCiphertexts(bad));
  }
});

test('decryption with the wrong key fails', () => {
  const other = randomScalar();
  for (const message of [0n, 1n, 250n]) {
    const [ct] = encrypt(KEY, message);
    assert.ok(!decryptPoint(other, ct).equals(G.mul(message)));
    throwsCrypto(() => decrypt(other, ct, 100000n));
  }
  const [ct] = encrypt(G.mul(other), 3n);
  assert.equal(decrypt(other, ct, 10n), 3n);
  throwsCrypto(() => decrypt(SECRET, ct, 10n));
});

test('decrypt respects the maximum message', () => {
  const [ct] = encrypt(KEY, 50n);
  assert.equal(decrypt(SECRET, ct, 50n), 50n);
  throwsCrypto(() => decrypt(SECRET, ct, 49n));
  for (const badMax of [-1n, true, null, undefined, 2n ** 33n, 50, 50.5, '50']) {
    throwsCrypto(() => decrypt(SECRET, ct, badMax));
  }
});

test('the secret is reduced and must not be zero', () => {
  const [ct] = encrypt(KEY, 4n);
  assertPointEqual(decryptPoint(SECRET + N, ct), G.mul(4n));
  assertPointEqual(decryptPoint(SECRET - N, ct), G.mul(4n));
  for (const bad of [0n, N, -N, 2n * N, true, null, undefined, '1', 1.5, 1]) {
    throwsCrypto(() => decryptPoint(bad, ct));
    throwsCrypto(() => decrypt(bad, ct, 10n));
  }
  for (const badCt of [null, undefined, [ct.a, ct.b], ct.toObj(), ct.a, { a: ct.a, b: ct.b }]) {
    throwsCrypto(() => decryptPoint(SECRET, badCt));
  }
});

test('rerandomize keeps the message and changes the ciphertext', () => {
  const [ct, r] = encrypt(KEY, 9n);
  const [fresh, added] = rerandomize(KEY, ct);
  assert.ok(typeof added === 'bigint' && added >= 1n && added < N);
  assert.ok(!fresh.equals(ct) && !fresh.a.equals(ct.a) && !fresh.b.equals(ct.b));
  assert.equal(decrypt(SECRET, fresh, 10n), 9n);
  ctEqual(fresh, encrypt(KEY, 9n, r + added)[0]);
  ctEqual(fresh.sub(ct), encrypt(KEY, 0n, added)[0]);
  const [again, addedAgain] = rerandomize(KEY, ct);
  assert.ok(!again.equals(fresh) && addedAgain !== added);
  const [fixed, used] = rerandomize(KEY, ct, 5n);
  assert.equal(used, 5n);
  ctEqual(fixed, new Ciphertext(ct.a.add(G.mul(5n)), ct.b.add(KEY.mul(5n))));
  const [reduced, usedReduced] = rerandomize(KEY, ct, 5n + N);
  ctEqual(reduced, fixed);
  assert.equal(usedReduced, 5n);
});

test('rerandomize works on ciphertexts with infinite components', () => {
  const [ct] = encrypt(KEY, 3n);
  const zero = ct.sub(ct);
  const [fresh, added] = rerandomize(KEY, zero);
  ctEqual(fresh, encrypt(KEY, 0n, added)[0]);
  assert.equal(decrypt(SECRET, fresh, 1n), 0n);
});

test('invalid keys, messages and randomness are rejected', () => {
  const [ct] = encrypt(KEY, 1n);
  for (const badKey of [INFINITY, null, undefined, KEY.toBytes(), KEY.toHex(), 5, { x: KEY.x, y: KEY.y }]) {
    throwsCrypto(() => encrypt(badKey, 1n));
    throwsCrypto(() => rerandomize(badKey, ct));
  }
  for (const badMessage of [true, false, null, undefined, '1', 1, 1.5, Uint8Array.of(1)]) {
    throwsCrypto(() => encrypt(KEY, badMessage));
  }
  for (const badRandomness of [0n, N, -N, 3n * N, true, '5', 2, 2.5, Uint8Array.of(5)]) {
    throwsCrypto(() => encrypt(KEY, 1n, badRandomness));
    throwsCrypto(() => rerandomize(KEY, ct, badRandomness));
  }
  for (const badCt of [null, undefined, [ct.a, ct.b], ct.toObj()]) throwsCrypto(() => rerandomize(KEY, badCt));
});

test('ciphertext components must be points', () => {
  for (const [a, b] of [[1n, 2n], [G, null], [G.toBytes(), G], [G, G.toHex()], [undefined, undefined],
    [{ x: G.x, y: G.y }, G]]) {
    throwsCrypto(() => new Ciphertext(a, b));
  }
});

test('a ciphertext is immutable and typed in arithmetic', () => {
  const [ct, r] = encrypt(KEY, 2n);
  assert.throws(() => {
    ct.a = G;
  }, TypeError);
  assert.ok(Object.isFrozen(ct));
  assert.ok(ct.equals(new Ciphertext(ct.a, ct.b)) && ct.equals(encrypt(KEY, 2n, r)[0]));
  assert.ok(!ct.equals(null) && !ct.equals(ct.toObj()) && !ct.equals(new Ciphertext(ct.b, ct.a)));
  for (const other of [5, G, null, undefined, [ct.a, ct.b], { a: ct.a, b: ct.b }]) {
    assert.throws(() => ct.add(other), TypeError);
    assert.throws(() => ct.sub(other), TypeError);
  }
});

test('infinite components compute but do not encode', () => {
  const [ct] = encrypt(KEY, 4n);
  const zero = ct.sub(ct);
  ctEqual(zero, new Ciphertext(INFINITY, INFINITY));
  throwsCrypto(() => zero.toObj());
  ctEqual(zero.add(ct), ct);
  ctEqual(ct.add(zero), ct);
  ctEqual(ct.sub(zero), ct);
  ctEqual(zero.neg(), zero);
  ctEqual(zero.scale(7n), zero);
  assertPointEqual(decryptPoint(SECRET, zero), INFINITY);
  assert.equal(decrypt(SECRET, zero, 3n), 0n);
  ctEqual(sumCiphertexts([ct, zero, ct]), ct.add(ct));
  // Only one component at infinity: a "ciphertext" with no randomness at all.
  const exposed = new Ciphertext(INFINITY, G.mul(4n));
  throwsCrypto(() => exposed.toObj());
  assert.equal(decrypt(SECRET, exposed, 4n), 4n);
  assert.equal(decrypt(SECRET, exposed.add(ct), 8n), 8n);
  const half = new Ciphertext(ct.a, INFINITY);
  throwsCrypto(() => half.toObj());
  assertPointEqual(half.add(ct).b, ct.b);
});

test('encoding round trip', () => {
  for (const message of [0n, 1n, -1n, 12345n]) {
    const [ct] = encrypt(KEY, message);
    const obj = ct.toObj();
    assert.deepEqual(Object.keys(obj).sort(), ['a', 'b']);
    assert.deepEqual(obj, { a: ct.a.toHex(), b: ct.b.toHex() });
    for (const value of Object.values(obj)) assert.match(value, /^[0-9a-f]{66}$/);
    ctEqual(Ciphertext.fromObj(obj), ct);
    ctEqual(Ciphertext.fromObj(canonicalLoads(canonicalBytes(obj))), ct);
    assert.deepEqual(Ciphertext.fromObj(obj).toObj(), obj);
  }
});

test('fromObj is strict', () => {
  const [ct] = encrypt(KEY, 1n);
  const good = ct.toObj();
  const notOnCurve = '02' + '00'.repeat(31) + '05';
  const bytes = Uint8Array.from(good.a.match(/../g), (h) => parseInt(h, 16));
  const badObjects = [
    null, undefined, [], [good.a, good.b], 'ab', 5, ct, new Map(Object.entries(good)),
    {},
    { a: good.a },
    { b: good.b },
    { ...good, c: good.a },
    { a: good.a, B: good.b },
    { a: good.a, b: good.b, '': '' },
    { a: good.a.toUpperCase(), b: good.b },
    { a: good.a, b: good.b.toUpperCase() },
    { a: good.a.slice(0, -2), b: good.b },
    { a: good.a + '00', b: good.b },
    { a: ' ' + good.a.slice(1), b: good.b },
    { a: good.a.slice(0, 64) + '  ', b: good.b },
    { a: good.a, b: good.b + String.fromCharCode(10) },
    { a: '0x' + good.a.slice(2), b: good.b },
    { a: good.a, b: 'zz'.repeat(33) },
    { a: good.a, b: '00'.repeat(33) },
    { a: good.a, b: '04' + good.b.slice(2) },
    { a: notOnCurve, b: good.b },
    { a: good.a, b: notOnCurve },
    { a: bytes, b: good.b },
    { a: good.a, b: null },
    { a: good.a, b: undefined },
    { a: 1, b: 2 },
    { a: true, b: false },
    { a: ct.a, b: ct.b },
    { a: [good.a], b: good.b },
  ];
  badObjects.forEach((bad, number) => {
    assert.throws(() => Ciphertext.fromObj(bad), (error) => {
      assert.ok(error.name === 'CryptoError' || error.name === 'InvalidPoint', `case ${number}: ${error}`);
      return true;
    });
  });
  throwsCrypto(() => Ciphertext.fromObj({ a: good.a, b: notOnCurve }), InvalidPoint);
});

test('decoded ciphertexts never hold infinity', () => {
  const [ct] = encrypt(KEY, 1n);
  const decoded = Ciphertext.fromObj(ct.toObj());
  assert.ok(Point.isPoint(decoded.a) && Point.isPoint(decoded.b));
  assert.ok(!decoded.a.isInfinity && !decoded.b.isInfinity);
});

test('threshold-style partial decryption', () => {
  // Trustees each remove their share of the mask; elgamal must not get in the way.
  const x1 = randomScalar();
  const x2 = randomScalar();
  const joint = G.mul(x1).add(G.mul(x2));
  const [ct] = encrypt(joint, 17n);
  assertPointEqual(ct.b.sub(ct.a.mul(x1)).sub(ct.a.mul(x2)), G.mul(17n));
  assert.equal(decrypt(x1 + x2, ct, 20n), 17n);
});

// -- small discrete logarithms (tests/unit/test_dlog.py) ---------------------------

test('dlog: every value in a small range and none beyond', () => {
  // 0..400 crosses several blocks of the smallest table (width 129), so both
  // sides of every block centre, the centres themselves and the block edges
  // are all exercised.
  const limit = 400n;
  let point = INFINITY;
  for (let m = 0n; m <= limit; m++) {
    assert.equal(solveDlog(point, limit), m);
    point = point.add(G);
  }
  for (let beyond = limit + 1n; beyond < limit + 140n; beyond++) {
    throwsCrypto(() => solveDlog(point, limit));
    point = point.add(G);
  }
});

test('dlog: boundaries', () => {
  for (const maxValue of [0n, 1n, 2n, 63n, 64n, 65n, 127n, 128n, 129n, 130n, 257n, 258n, 1000n, 4095n, 4096n,
    4097n, 10n ** 5n, 10n ** 7n]) {
    assert.equal(solveDlog(INFINITY, maxValue), 0n);
    assert.equal(solveDlog(G.mul(maxValue), maxValue), maxValue);
    if (maxValue >= 1n) {
      assert.equal(solveDlog(G, maxValue), 1n);
      assert.equal(solveDlog(G.mul(maxValue - 1n), maxValue), maxValue - 1n);
    }
    throwsCrypto(() => solveDlog(G.mul(maxValue + 1n), maxValue));
    throwsCrypto(() => solveDlog(G.mul(maxValue + 2n), maxValue));
  }
});

test('dlog: block edges for every table size', () => {
  // Values at the start, centre and end of the first, middle and last blocks.
  for (const [maxValue, size] of [[5000n, 128n], [20000n, 256n], [10n ** 5n, 512n], [10n ** 6n, 1024n]]) {
    assert.ok(size * size > maxValue && (size / 2n) * (size / 2n) <= maxValue); // the size dlog.py picks
    const width = 2n * size + 1n;
    const last = maxValue / width;
    assert.ok(last >= 2n);
    for (const block of new Set([0n, 1n, last / 2n, last - 1n, last])) {
      const start = block * width;
      const centre = start + size;
      const end = start + 2n * size;
      for (const m of new Set([start, start + 1n, centre - 1n, centre, centre + 1n, end - 1n, end, end + 1n])) {
        if (m <= maxValue) assert.equal(solveDlog(G.mul(m), maxValue), m);
        else throwsCrypto(() => solveDlog(G.mul(m), maxValue));
      }
    }
  }
});

test('dlog: ten million works', () => {
  const top = 10n ** 7n;
  for (const m of [0n, 1n, 2n, 4096n, 8193n, 5n * 10n ** 6n, 9999999n, top]) {
    assert.equal(solveDlog(G.mul(m), top), m);
  }
  for (const m of [top + 1n, top + 8193n, 2n * top]) throwsCrypto(() => solveDlog(G.mul(m), top));
});

test('dlog: the range is respected even when the table could answer', () => {
  // 100 sits inside the first block of every table; the limit must still win.
  assert.equal(solveDlog(G.mul(100n), 100n), 100n);
  throwsCrypto(() => solveDlog(G.mul(100n), 99n));
  throwsCrypto(() => solveDlog(G, 0n));
});

test('dlog: negative and unrelated points are not solved', () => {
  // -k*G shares its x coordinate with k*G; it must never be mistaken for it.
  let point = INFINITY;
  for (let k = 1n; k < 300n; k++) {
    point = point.sub(G);
    assertPointEqual(point, G.mul(N - k));
    throwsCrypto(() => solveDlog(point, 1000n));
  }
  for (let i = 0; i < 5; i++) throwsCrypto(() => solveDlog(G.mul(randomScalar()), 5000n));
});

test('dlog: random values', () => {
  for (const limit of [10n, 1000n, 70000n]) {
    for (let i = 0; i < 20; i++) {
      const m = randomScalar() % (limit + 1n);
      assert.equal(solveDlog(G.mul(m), limit), m);
    }
  }
});

test('dlog: invalid arguments', () => {
  for (const badPoint of [null, undefined, 5, [1n, 2n], G.toBytes(), '02' + '00'.repeat(32), { x: G.x, y: G.y }]) {
    throwsCrypto(() => solveDlog(badPoint, 10n));
  }
  for (const badMax of [-1n, true, false, null, undefined, '10', MAX_DLOG_VALUE + 1n, N, 10, 10.5]) {
    throwsCrypto(() => solveDlog(G, badMax));
    throwsCrypto(() => solveDlog(INFINITY, badMax));
  }
  assert.equal(MAX_DLOG_VALUE, 2n ** 32n);
});

const slowOnly = process.env.MEDIVOTE_SLOW === '1' ? {} : { skip: 'set MEDIVOTE_SLOW=1 to run (a few seconds)' };

test('dlog: the largest range (builds the 65536-entry table)', slowOnly, () => {
  for (const m of [0n, 1n, 65536n, 2n ** 31n + 12345n, MAX_DLOG_VALUE - 1n, MAX_DLOG_VALUE]) {
    assert.equal(solveDlog(G.mul(m), MAX_DLOG_VALUE), m);
  }
  throwsCrypto(() => solveDlog(G.mul(MAX_DLOG_VALUE + 1n), MAX_DLOG_VALUE));
  const [ct] = encrypt(KEY, 4000000000n);
  assert.equal(decrypt(SECRET, ct, MAX_DLOG_VALUE), 4000000000n);
});
