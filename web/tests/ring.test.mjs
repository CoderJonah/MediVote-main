// Linkable ring signatures: correctness, linkability and every rejection path.
//
// A port of tests/unit/test_ring.py.  ring.mjs is cross-checked against a
// second, deliberately naive implementation of the textbook LSAG equations
// written here with plain point arithmetic (the ref* helpers).  That reference
// spells out the transcript (the three domain tags and the order of the hashed
// parts), so a change to what is hashed fails here, and it lets the attack
// tests build signatures the real signer refuses to produce.

import assert from 'node:assert/strict';
import test from 'node:test';

import { canonicalBytes, canonicalLoads, taggedHash } from '../js/medivote/codec.mjs';
import { CryptoError, InvalidPoint } from '../js/medivote/errors.mjs';
import {
  G,
  INFINITY,
  N,
  Point,
  baseMul,
  hashToPoint,
  randomScalar,
  scalarInv,
  scalarToHex,
} from '../js/medivote/group.mjs';
import { concatBytes } from '../js/medivote/hash.mjs';
import * as index from '../js/medivote/index.mjs';
import {
  MAX_RING_SIZE,
  RingSignature,
  _withSources,
  checkRing,
  keyImage,
  linkBase,
  ringDigest,
  sign,
  verify,
} from '../js/medivote/ring.mjs';
import * as sigma from '../js/medivote/sigma.mjs';
import {
  be32,
  chain,
  replaceAt,
  stuck,
  testKeys,
  testSecrets,
  throwsCrypto,
  toHex,
  u,
  withRandom,
} from './helpers.mjs';

const TAG = u('medivote-test/election-1');
const OTHER_TAG = u('medivote-test/election-2');
const MSG = u('ballot digest');

// Fixed keys make a failure reproducible; the signatures themselves stay random.
const SECRETS = testSecrets(17);
const KEYS = testKeys(SECRETS);
const OUTSIDER = SECRETS[16]; // a real key that is never placed in a ring

const RING4 = KEYS.slice(0, 4);
const SIGNER = 2;

/** One honest signature by SECRETS[SIGNER] over RING4, shared by the tamper tests. */
const good = sign(MSG, RING4, SECRETS[SIGNER], TAG);

/** A copy of `signature` with some fields replaced, also by values of the wrong type. */
function withFields(signature, changes) {
  return new RingSignature(
    'keyImage' in changes ? changes.keyImage : signature.keyImage,
    'c0' in changes ? changes.c0 : signature.c0,
    'responses' in changes ? changes.responses : signature.responses,
  );
}

const nonZero = (value) => (value === 0n ? 1n : value);
const modN = (value) => ((value % N) + N) % N;
const append = (bytes, ...extra) => concatBytes(bytes, Uint8Array.from(extra));

// -- reference implementation (textbook equations, no multiMul) -----------------

function refChallenge(message, ring, image, tag, left, right) {
  const digest = taggedHash('medivote/ring/digest', ...ring.map((member) => member.toBytes()));
  return sigma.challenge('lsag', digest, tag, image.toBytes(), message, left.toBytes(), right.toBytes());
}

/** c_0 .. c_n as the verification equations define them; valid iff c_n == c_0. */
function refChallenges(message, ring, signature, tag) {
  const base = hashToPoint('ring/link', tag);
  const image = signature.keyImage;
  const cs = [signature.c0];
  ring.forEach((member, i) => {
    const s = signature.responses[i];
    const c = cs[cs.length - 1];
    const left = G.mul(s).add(member.mul(c));
    const right = base.mul(s).add(image.mul(c));
    cs.push(refChallenge(message, ring, image, tag, left, right));
  });
  return cs;
}

function refVerify(message, ring, signature, tag) {
  const cs = refChallenges(message, ring, signature, tag);
  return cs[cs.length - 1] === cs[0];
}

/** Textbook signer that *claims* position `position` with whatever secret and image it is given. */
function refSign(message, ring, position, secret, tag, image = null) {
  const base = hashToPoint('ring/link', tag);
  if (image === null) image = base.mul(secret);
  const size = ring.length;
  const k = randomScalar();
  let c = refChallenge(message, ring, image, tag, G.mul(k), base.mul(k));
  const cs = new Array(size).fill(0n);
  const ss = new Array(size).fill(0n);
  for (let step = 1; step < size; step++) {
    const i = (position + step) % size;
    cs[i] = c;
    ss[i] = randomScalar();
    c = refChallenge(message, ring, image, tag, G.mul(ss[i]).add(ring[i].mul(c)), base.mul(ss[i]).add(image.mul(c)));
  }
  cs[position] = c;
  ss[position] = modN(k - c * secret);
  return new RingSignature(image, cs[0], ss);
}

// -- known answers: these pin the wire format and the domain tags ----------------

const KAT_TAG = u('medivote-kat/election');
const KAT_MSG = u('medivote ring kat');
const KAT_RING = [G, G.mul(2n), G.mul(3n)];
const KAT_SIGNATURE = {
  c0: '9cbc152c2d59087ffdb947b934563e21a4f3f4327773b8cffde22301e46c36cc',
  key_image: '03af9be22597024e86122d0f37b342c779f0c90e0ee82898cff34726e814d3c3a8',
  s: [
    'e4e44bd9a3a33220d6239bac9c1f0d6a73b3e367d202622690661d43291275c6',
    'ff3d4027bb6e21e21f286b4893e53c0e43c49a6f7c326efbc0b8ae8bfacab2ed',
    '2b7dba2f41efa19e21507986a6e0eb62ebc2f8c5d3175cea6c1537209f783131',
  ],
};

test('known answers from the Python implementation', () => {
  const base = linkBase(KAT_TAG);
  assert.equal(base.toHex(), '02daf6e2a4695f92f1eb727fda6c3cda11fd970837ea2f667d8de4c44e8bed96f6');
  assert.ok(base.equals(hashToPoint('ring/link', KAT_TAG)));
  assert.ok(keyImage(1n, KAT_TAG).equals(base));
  assert.equal(keyImage(2n, KAT_TAG).toHex(), KAT_SIGNATURE.key_image);
  assert.equal(toHex(ringDigest(KAT_RING)), 'e3bab468b6d3341900e91f42bf97d8adbe0b500856f7f9a855803bfcbe67e255');
  assert.deepEqual(ringDigest(KAT_RING), taggedHash('medivote/ring/digest', ...KAT_RING.map((p) => p.toBytes())));
  const frozen = RingSignature.fromObj(KAT_SIGNATURE, 3);
  assert.equal(verify(KAT_MSG, KAT_RING, frozen, KAT_TAG), true);
  assert.equal(refVerify(KAT_MSG, KAT_RING, frozen, KAT_TAG), true);
  assert.deepEqual(frozen.toObj(), KAT_SIGNATURE);
});

// -- link base, key image, ring digest, ring rules --------------------------------

test('link base and key image', () => {
  const base = linkBase(TAG);
  assert.ok(base.equals(linkBase(TAG)) && !base.isInfinity && !base.equals(G));
  assert.ok(!linkBase(OTHER_TAG).equals(base) && !linkBase(new Uint8Array(0)).equals(base));
  assert.ok(linkBase(Buffer.from(TAG)).equals(base));
  const x = SECRETS[0];
  assert.ok(keyImage(x, TAG).equals(base.mul(x)));
  assert.ok(!keyImage(x, TAG).equals(KEYS[0])); // the image is not the public key
  assert.ok(keyImage(N - 1n, TAG).equals(base.neg()));
  for (const bad of [0n, N, N + x, -1n, true, false, '5', 1, 5, 1.5, null, undefined, Uint8Array.of(1)]) {
    throwsCrypto(() => keyImage(bad, TAG));
  }
  for (const bad of [null, undefined, 'tag', 5, [1], new ArrayBuffer(4), new DataView(new ArrayBuffer(4))]) {
    throwsCrypto(() => linkBase(bad));
    throwsCrypto(() => keyImage(x, bad));
  }
});

test('ring digest binds members and order', () => {
  const digest = ringDigest(RING4);
  assert.equal(digest.length, 32);
  assert.deepEqual(ringDigest(Array.from(RING4)), digest);
  const others = [
    RING4.slice(0, 3),
    [...RING4, KEYS[4]],
    [KEYS[4], ...RING4],
    [RING4[1], RING4[0], RING4[2], RING4[3]],
    [...RING4.slice(1), RING4[0]],
    [...RING4].reverse(),
    [...RING4.slice(0, 3), KEYS[4]],
    [...RING4.slice(0, 3), RING4[3].neg()],
  ];
  const digests = new Set([toHex(digest), ...others.map((other) => toHex(ringDigest(other)))]);
  assert.equal(digests.size, others.length + 1);
});

function* generate(items) {
  yield* items;
}

const BAD_RINGS = [
  [],
  [INFINITY],
  [KEYS[0], INFINITY, KEYS[1]],
  [KEYS[0], KEYS[0]],
  [KEYS[0], KEYS[1], KEYS[2], KEYS[0]],
  [KEYS[0], Point.fromBytes(KEYS[0].toBytes())], // equal, not identical
  [KEYS[0], null],
  [KEYS[0], undefined],
  [KEYS[0], , KEYS[1]], // eslint-disable-line no-sparse-arrays
  [KEYS[0], KEYS[1].toBytes()],
  [KEYS[0], KEYS[1].toHex()],
  [KEYS[0], 5],
  [KEYS[0], { x: KEYS[1].x, y: KEYS[1].y }],
  [[KEYS[0]]],
  null,
  undefined,
  5,
  'ring',
  u('ring'),
  KEYS[0],
  new Set(KEYS.slice(0, 3)),
  new Map(KEYS.slice(0, 3).map((key) => [key, 1])),
  { 0: KEYS[0], 1: KEYS[1], length: 2 },
  generate(KEYS.slice(0, 3)),
  KEYS.slice(0, 3)[Symbol.iterator](),
];

test('invalid rings are refused everywhere', () => {
  BAD_RINGS.forEach((bad, number) => {
    throwsCrypto(() => checkRing(bad));
    throwsCrypto(() => ringDigest(bad));
    throwsCrypto(() => sign(MSG, bad, SECRETS[0], TAG));
    assert.equal(verify(MSG, bad, good, TAG), false, `bad ring number ${number}`);
  });
  assert.equal(verify(MSG, RING4, good, TAG), true);
});

test('ring size limits', () => {
  assert.equal(MAX_RING_SIZE, 1024);
  const points = chain(MAX_RING_SIZE + 1, KEYS[0]);
  checkRing(points.slice(0, 1));
  checkRing(points.slice(0, MAX_RING_SIZE));
  assert.equal(ringDigest(points.slice(0, MAX_RING_SIZE)).length, 32);
  throwsCrypto(() => checkRing(points));
  throwsCrypto(() => ringDigest(points));
  throwsCrypto(() => sign(MSG, points, SECRETS[0], TAG)); // the signer is a member; only the size is wrong
  const responses = Array.from({ length: MAX_RING_SIZE + 1 }, (_, i) => BigInt(i + 1));
  const oversized = new RingSignature(keyImage(SECRETS[0], TAG), 5n, responses);
  assert.equal(verify(MSG, points, oversized, TAG), false);
});

// -- honest path -------------------------------------------------------------------

test('sign and verify', () => {
  for (const size of [1, 2, 3, 16]) {
    const ring = KEYS.slice(0, size);
    const position = Math.floor((size * 7) / 10); // 0, 1, 2, 11
    const signature = sign(MSG, ring, SECRETS[position], TAG);
    assert.equal(verify(MSG, ring, signature, TAG), true);
    assert.equal(refVerify(MSG, ring, signature, TAG), true);
    assert.ok(signature.keyImage.equals(keyImage(SECRETS[position], TAG)));
    assert.ok(Array.isArray(signature.responses) && signature.responses.length === size);
    assert.ok(Object.isFrozen(signature) && Object.isFrozen(signature.responses));
    for (const s of [signature.c0, ...signature.responses]) assert.ok(typeof s === 'bigint' && s > 0n && s < N);
    assert.equal(verify(append(MSG, 0x21), ring, signature, TAG), false);
    assert.equal(verify(MSG, ring, signature, OTHER_TAG), false);
  }
});

test('every signer position, and textbook signatures are accepted', () => {
  const ring = KEYS.slice(0, 5);
  for (let position = 0; position < 5; position++) {
    const signature = sign(MSG, ring, SECRETS[position], TAG);
    assert.equal(verify(MSG, ring, signature, TAG), true);
    const cs = refChallenges(MSG, ring, signature, TAG);
    assert.ok(cs[cs.length - 1] === cs[0] && cs[0] === signature.c0);
    assert.ok(signature.keyImage.equals(keyImage(SECRETS[position], TAG)));
    // and the other way round: a textbook signature is accepted by the module
    assert.equal(verify(MSG, ring, refSign(MSG, ring, position, SECRETS[position], TAG), TAG), true);
  }
});

test('message and tag shapes', () => {
  const ring = KEYS.slice(0, 2);
  const x = SECRETS[1];
  const empty = new Uint8Array(0);
  for (const [message, tag] of [[empty, TAG], [new Uint8Array(5000), TAG], [MSG, empty], [empty, empty],
    [MSG, Uint8Array.of(0)]]) {
    const signature = sign(message, ring, x, tag);
    assert.ok(verify(message, ring, signature, tag) && refVerify(message, ring, signature, tag));
  }
  // a Buffer or a view into a larger buffer is accepted and means the same bytes
  const padded = concatBytes(Uint8Array.of(9, 9), MSG, Uint8Array.of(9));
  const view = padded.subarray(2, 2 + MSG.length);
  const signature = sign(Buffer.from(MSG), ring, x, Buffer.from(TAG));
  assert.equal(verify(MSG, ring, signature, TAG), true);
  assert.equal(verify(view, ring, signature, Buffer.from(TAG)), true);
  assert.equal(verify(MSG, ring, sign(view, ring, x, TAG), TAG), true);
  // the split between message and tag is not ambiguous
  const split = sign(u('ab'), ring, x, u('c'));
  assert.equal(verify(u('ab'), ring, split, u('c')), true);
  assert.equal(verify(u('a'), ring, split, u('bc')), false);
  assert.equal(verify(u('abc'), ring, split, empty), false);
});

test('a signature is a snapshot: later changes to its inputs do not reach it', () => {
  const ring = KEYS.slice(0, 3);
  const message = Uint8Array.from(MSG);
  const signature = sign(message, ring, SECRETS[0], TAG);
  message[0] ^= 1;
  ring.reverse();
  assert.equal(verify(MSG, KEYS.slice(0, 3), signature, TAG), true);
  const responses = [1n, 2n, 3n];
  const built = new RingSignature(signature.keyImage, 5n, responses);
  responses[0] = 99n;
  assert.deepEqual(Array.from(built.responses), [1n, 2n, 3n]);
  assert.throws(() => {
    built.responses[0] = 7n;
  }, TypeError);
  assert.throws(() => {
    built.c0 = 1n;
  }, TypeError);
});

// -- linkability -------------------------------------------------------------------

test('the key image is the same across rings and messages', () => {
  const x = SECRETS[5];
  const publicKey = KEYS[5];
  const expected = keyImage(x, TAG);
  const rings = [
    [publicKey],
    [publicKey, KEYS[0]],
    [KEYS[0], publicKey],
    [KEYS[1], KEYS[2], publicKey, KEYS[3]],
    [KEYS[9], publicKey, KEYS[8], KEYS[7], KEYS[6]],
  ];
  rings.forEach((ring, number) => {
    const message = u(`ballot ${number}`);
    const signature = sign(message, ring, x, TAG);
    assert.equal(verify(message, ring, signature, TAG), true);
    assert.ok(signature.keyImage.equals(expected));
  });
  // another election: the same voter gets an unrelated image
  const elsewhere = sign(MSG, rings[1], x, OTHER_TAG);
  assert.equal(verify(MSG, rings[1], elsewhere, OTHER_TAG), true);
  assert.ok(elsewhere.keyImage.equals(keyImage(x, OTHER_TAG)) && !elsewhere.keyImage.equals(expected));
});

test('different keys give different images', () => {
  const images = new Set(SECRETS.map((x) => keyImage(x, TAG).toHex()));
  assert.equal(images.size, SECRETS.length);
  for (const x of SECRETS) assert.ok(!images.has(keyImage(x, OTHER_TAG).toHex()));
  for (const key of KEYS) assert.ok(!images.has(key.toHex()));
  const first = sign(MSG, RING4, SECRETS[0], TAG);
  const second = sign(MSG, RING4, SECRETS[1], TAG);
  assert.ok(!first.keyImage.equals(second.keyImage));
});

// -- tampering with the statement --------------------------------------------------

test('fails under another message or tag', () => {
  assert.equal(verify(MSG, RING4, good, TAG), true);
  for (const message of [new Uint8Array(0), MSG.subarray(0, MSG.length - 1), append(MSG, 0), u('Ballot digest'),
    Uint8Array.from(MSG).reverse()]) {
    assert.equal(verify(message, RING4, good, TAG), false);
  }
  for (const tag of [new Uint8Array(0), OTHER_TAG, TAG.subarray(0, TAG.length - 1), append(TAG, 0)]) {
    assert.equal(verify(MSG, RING4, good, tag), false);
  }
  assert.equal(verify(TAG, RING4, good, MSG), false);
});

test('fails with a member replaced', () => {
  for (let position = 0; position < 4; position++) {
    for (const substitute of [KEYS[9], RING4[position].neg(), RING4[position].add(G)]) {
      assert.equal(verify(MSG, replaceAt(RING4, position, substitute), good, TAG), false);
    }
  }
});

test('fails with the ring reordered', () => {
  const orders = [[1, 0, 2, 3], [0, 1, 3, 2], [3, 2, 1, 0], [1, 2, 3, 0], [2, 3, 0, 1], [0, 2, 1, 3]];
  for (const order of orders) {
    const ring = order.map((i) => RING4[i]);
    assert.equal(verify(MSG, ring, good, TAG), false);
    // moving the responses along with the members does not help either
    const moved = withFields(good, { responses: order.map((i) => good.responses[i]) });
    assert.equal(verify(MSG, ring, moved, TAG), false);
  }
});

test('fails when ring and signature are rotated together', () => {
  // Without the ring digest in the hash this would verify: the attacker reads
  // every intermediate challenge off a valid signature and starts the walk later.
  const cs = refChallenges(MSG, RING4, good, TAG);
  assert.equal(cs[cs.length - 1], cs[0]);
  for (let shift = 1; shift < 4; shift++) {
    const ring = [...RING4.slice(shift), ...RING4.slice(0, shift)];
    const rotated = new RingSignature(good.keyImage, cs[shift],
      [...good.responses.slice(shift), ...good.responses.slice(0, shift)]);
    assert.equal(verify(MSG, ring, rotated, TAG), false);
    assert.equal(verify(MSG, RING4, rotated, TAG), false);
  }
});

test('fails with a member added or removed', () => {
  const extra = KEYS[9];
  const s = good.responses;
  for (let position = 0; position < 5; position++) {
    const ring = [...RING4.slice(0, position), extra, ...RING4.slice(position)];
    assert.equal(verify(MSG, ring, good, TAG), false); // sizes no longer match
    const padded = withFields(good, { responses: [...s.slice(0, position), randomScalar(), ...s.slice(position)] });
    assert.equal(verify(MSG, ring, padded, TAG), false); // sizes match again, the ring is still another ring
    assert.equal(verify(MSG, RING4, padded, TAG), false);
  }
  for (let position = 0; position < 4; position++) {
    const ring = [...RING4.slice(0, position), ...RING4.slice(position + 1)];
    assert.equal(verify(MSG, ring, good, TAG), false);
    const trimmed = withFields(good, { responses: [...s.slice(0, position), ...s.slice(position + 1)] });
    assert.equal(verify(MSG, ring, trimmed, TAG), false);
    assert.equal(verify(MSG, RING4, trimmed, TAG), false);
  }
});

// -- tampering with the signature --------------------------------------------------

test('fails with any response or c0 changed', () => {
  for (let position = 0; position < 4; position++) {
    for (const delta of [1n, N - 1n, 2n]) {
      const changed = nonZero((good.responses[position] + delta) % N);
      assert.equal(verify(MSG, RING4, withFields(good, { responses: replaceAt(good.responses, position, changed) }),
        TAG), false);
    }
    const swapped = Array.from(good.responses);
    const next = (position + 1) % 4;
    [swapped[position], swapped[next]] = [swapped[next], swapped[position]];
    assert.equal(verify(MSG, RING4, withFields(good, { responses: swapped }), TAG), false);
  }
  for (const c0 of [nonZero((good.c0 + 1n) % N), nonZero(modN(good.c0 - 1n)), N - good.c0, randomScalar()]) {
    assert.equal(verify(MSG, RING4, withFields(good, { c0 }), TAG), false);
  }
  // every later challenge of the walk is a wrong c0 as well
  for (const c of refChallenges(MSG, RING4, good, TAG).slice(1, -1)) {
    assert.equal(verify(MSG, RING4, withFields(good, { c0: c }), TAG), false);
  }
});

test('fails with the key image replaced', () => {
  const base = linkBase(TAG);
  const replacements = [
    base.mul(randomScalar()), // a valid image of nobody
    baseMul(randomScalar()),
    ...RING4, // each ring member's public key, the signer's included
    good.keyImage.neg(),
    good.keyImage.add(base),
    good.keyImage.mul(2n),
    base,
    G,
    keyImage(SECRETS[SIGNER], OTHER_TAG), // the signer's image in another election
    ...[0, 1, 3].map((i) => keyImage(SECRETS[i], TAG)), // other members' images
  ];
  for (const image of replacements) {
    assert.ok(!image.equals(good.keyImage));
    assert.equal(verify(MSG, RING4, withFields(good, { keyImage: image }), TAG), false);
  }
});

test('malformed signatures give false, not an exception', () => {
  const s = Array.from(good.responses);
  const head = s.slice(0, 3);
  const malformed = [
    { keyImage: INFINITY },
    { keyImage: null },
    { keyImage: undefined },
    { keyImage: good.keyImage.toBytes() },
    { keyImage: good.keyImage.toHex() },
    { keyImage: { x: good.keyImage.x, y: good.keyImage.y } },
    { c0: 0n },
    { c0: N },
    { c0: good.c0 + N },
    { c0: good.c0 - N },
    { c0: -good.c0 },
    { c0: true },
    { c0: null },
    { c0: undefined },
    { c0: scalarToHex(good.c0) },
    { c0: 1 },
    { c0: 1.5 },
    { c0: Number(good.c0 % 1000n) },
    { responses: [] },
    { responses: head },
    { responses: [...s, randomScalar()] },
    { responses: [...s, ...s] },
    { responses: null },
    { responses: undefined },
    { responses: 5 },
    { responses: 'abcd' },
    { responses: new Set(s) },
    { responses: { 0: s[0], 1: s[1], 2: s[2], 3: s[3], length: 4 } },
    { responses: BigUint64Array.of(1n, 2n, 3n, 4n) },
    { responses: [...head, 0n] },
    { responses: [0n, ...s.slice(1)] },
    { responses: [...head, N] },
    { responses: [...head, true] },
    { responses: [...head, null] },
    { responses: [...head, undefined] },
    { responses: [...head, scalarToHex(s[3])] },
    { responses: [...head, 1] },
    { responses: [...head, 1.5] },
    { responses: [...head, -s[3]] },
    { responses: [s[0], , s[2], s[3]] }, // eslint-disable-line no-sparse-arrays
  ];
  malformed.forEach((changes, number) => {
    assert.equal(verify(MSG, RING4, withFields(good, changes), TAG), false, `malformed number ${number}`);
  });
});

test('unreduced scalars are not a second encoding', () => {
  // s + N and s - N are the same scalar to the group arithmetic.  Accepting
  // them would give one signature many encodings (and many transaction ids).
  for (let position = 0; position < 4; position++) {
    for (const shift of [N, -N, 2n * N]) {
      const responses = replaceAt(good.responses, position, good.responses[position] + shift);
      assert.equal(verify(MSG, RING4, withFields(good, { responses }), TAG), false);
    }
  }
  assert.equal(verify(MSG, RING4, good, TAG), true);
});

test('verify gives false for wrong argument types', () => {
  const notBytes = [null, undefined, 'ballot digest', 5, [1, 2], toHex(MSG), MSG.buffer, new DataView(MSG.buffer),
    Array.from(MSG), new Uint16Array(4)];
  for (const bad of notBytes) {
    assert.equal(verify(bad, RING4, good, TAG), false);
    assert.equal(verify(MSG, RING4, good, bad), false);
    throwsCrypto(() => sign(bad, RING4, SECRETS[0], TAG));
    throwsCrypto(() => sign(MSG, RING4, SECRETS[0], bad));
  }
  const lookalike = { keyImage: good.keyImage, c0: good.c0, responses: good.responses, _wellFormed: () => true };
  const notSignatures = [null, undefined, good.toObj(), [good.keyImage, good.c0, good.responses],
    canonicalBytes(good.toObj()), 5, lookalike];
  for (const bad of notSignatures) assert.equal(verify(MSG, RING4, bad, TAG), false);
});

test('commitments at infinity give false, not an exception', () => {
  // A ring member can pick s_0 = -c_0 * x_0, which sends L_0 to infinity; a
  // point with no encoding must end verification, not crash it.
  const x = SECRETS[0];
  const base = linkBase(TAG);
  const c0 = randomScalar();
  const s0 = modN(N - c0 * x);
  assert.ok(baseMul(s0).add(KEYS[0].mul(c0)).isInfinity);
  const rest = [randomScalar(), randomScalar(), randomScalar()];
  const both = new RingSignature(keyImage(x, TAG), c0, [s0, ...rest]); // L_0 and R_0 at infinity
  const leftOnly = new RingSignature(base.mul(randomScalar()), c0, [s0, ...rest]);
  const s = randomScalar();
  const image = base.mul(modN((N - s) * scalarInv(c0)));
  assert.ok(base.mul(s).add(image.mul(c0)).isInfinity);
  const rightOnly = new RingSignature(image, c0, [s, ...rest]);
  for (const bad of [both, leftOnly, rightOnly]) assert.equal(verify(MSG, RING4, bad, TAG), false);
  assert.equal(verify(MSG, KEYS.slice(0, 1), new RingSignature(keyImage(x, TAG), c0, [s0]), TAG), false);
});

// -- forgery -----------------------------------------------------------------------

test('a non-member cannot sign', () => {
  // Refused for that reason, up front, in a ring of any size: with one member
  // there is no simulated step for a missing signer position to trip over.
  const notAMember = (ring, secret) => {
    assert.throws(() => sign(MSG, ring, secret, TAG), (error) => {
      assert.ok(error instanceof CryptoError, `${error?.constructor?.name}: ${error?.message}`);
      assert.match(error.message, /does not belong to a ring member/);
      return true;
    });
  };
  notAMember(RING4, OUTSIDER);
  notAMember(RING4, SECRETS[4]); // a registered key, but not in this ring
  notAMember([KEYS[0].neg(), KEYS[1]], SECRETS[0]);
  notAMember([KEYS[0]], SECRETS[1]);
  notAMember([KEYS[0]], OUTSIDER);
  notAMember(KEYS.slice(0, 2), OUTSIDER);
  // a secret that is only congruent to a member's key, or not a scalar at all
  const ringWithG = [G, KEYS[1]];
  assert.equal(verify(MSG, ringWithG, sign(MSG, ringWithG, 1n, TAG), TAG), true);
  for (const bad of [0n, N, N + 1n, 1n - N, -1n, true, '1', 1, 1.5, null, undefined, Uint8Array.of(1)]) {
    throwsCrypto(() => sign(MSG, ringWithG, bad, TAG));
  }
});

test('error messages never contain the secret key', () => {
  const secret = OUTSIDER;
  for (const attempt of [() => sign(MSG, RING4, secret, TAG), () => sign(MSG, [], secret, TAG),
    () => sign('x', RING4, secret, TAG), () => keyImage(secret + N, TAG)]) {
    try {
      attempt();
      assert.fail('expected an error');
    } catch (error) {
      const text = `${error.message} ${error.stack}`;
      assert.ok(!text.includes(secret.toString()) && !text.includes(secret.toString(16)));
    }
  }
});

test('random responses do not verify', () => {
  const images = [
    keyImage(SECRETS[0], TAG), // a real member's image, as seen on the chain
    KEYS[0],
    linkBase(TAG).mul(randomScalar()),
    baseMul(randomScalar()),
  ];
  for (const image of images) {
    for (let round = 0; round < 3; round++) {
      const forged = new RingSignature(image, randomScalar(), RING4.map(() => randomScalar()));
      assert.equal(verify(MSG, RING4, forged, TAG), false);
      // nor does feeding the walk's result back in as c0
      const cs = refChallenges(MSG, RING4, forged, TAG);
      assert.equal(verify(MSG, RING4, withFields(forged, { c0: cs[cs.length - 1] }), TAG), false);
    }
  }
  const single = new RingSignature(images[0], randomScalar(), [randomScalar()]);
  assert.equal(verify(MSG, KEYS.slice(0, 1), single, TAG), false);
});

test('closing the ring needs that member secret', () => {
  assert.equal(verify(MSG, RING4, refSign(MSG, RING4, 1, SECRETS[1], TAG), TAG), true);
  for (const position of [0, 3]) {
    // an outsider runs the whole algorithm and claims a position ...
    assert.equal(verify(MSG, RING4, refSign(MSG, RING4, position, OUTSIDER, TAG), TAG), false);
    // ... also when it reuses the image that member published earlier
    const stolen = keyImage(SECRETS[position], TAG);
    assert.equal(verify(MSG, RING4, refSign(MSG, RING4, position, OUTSIDER, TAG, stolen), TAG), false);
  }
  // a member closing the ring at somebody else's position
  assert.equal(verify(MSG, RING4, refSign(MSG, RING4, 2, SECRETS[1], TAG), TAG), false);
});

test('a member cannot vote twice with a made-up key image', () => {
  // The signer knows a ring secret, so the G side of every equation closes.
  // Only the H side stops a fresh "nullifier" for a second ballot.
  const x = SECRETS[1];
  const base = linkBase(TAG);
  const fakes = [
    base.mul(randomScalar()),
    base.mul(x + 1n),
    keyImage(x, TAG).neg(),
    keyImage(x, OTHER_TAG),
    keyImage(SECRETS[0], TAG),
    KEYS[1],
    baseMul(randomScalar()),
  ];
  for (const fake of fakes) {
    const forged = refSign(MSG, RING4, 1, x, TAG, fake);
    assert.ok(forged.keyImage.equals(fake));
    assert.equal(verify(MSG, RING4, forged, TAG), false);
  }
});

// -- encoding ----------------------------------------------------------------------

test('encoding round trip', () => {
  const obj = good.toObj();
  assert.deepEqual(Object.keys(obj).sort(), ['c0', 'key_image', 's']);
  assert.ok(obj.key_image === good.keyImage.toHex() && obj.key_image.length === 66);
  assert.equal(obj.c0, scalarToHex(good.c0));
  assert.deepEqual(obj.s, good.responses.map(scalarToHex));
  assert.ok(RingSignature.fromObj(obj).equals(good));
  assert.ok(RingSignature.fromObj(obj, 4).equals(good));
  assert.ok(RingSignature.fromObj(obj, null).equals(good) && RingSignature.fromObj(obj, undefined).equals(good));
  const wire = canonicalBytes(obj);
  const decoded = RingSignature.fromObj(canonicalLoads(wire), 4);
  assert.ok(decoded.equals(good) && good.equals(decoded));
  assert.deepEqual(canonicalBytes(decoded.toObj()), wire);
  assert.equal(verify(MSG, RING4, decoded, TAG), true);
  const single = sign(MSG, KEYS.slice(0, 1), SECRETS[0], TAG);
  assert.ok(RingSignature.fromObj(single.toObj(), 1).equals(single));
  assert.ok(!good.equals(single) && !good.equals(obj) && !good.equals(null));
  assert.ok(!good.equals(withFields(good, { c0: good.c0 + 1n })));
  assert.ok(!good.equals(withFields(good, { responses: good.responses.slice(0, 3) })));
  assert.ok(!good.equals(withFields(good, { keyImage: G })));
});

test('decoding is strict', () => {
  const obj = good.toObj();
  const c0 = obj.c0;
  const image = obj.key_image;
  const s = obj.s;
  const zero = '00'.repeat(32);
  const order = scalarToHex(N - 1n).slice(0, -2) + '41';
  assert.equal(BigInt('0x' + order), N);
  const hex32 = (value) => value.toString(16).padStart(64, '0');
  const badScalars = [
    zero, order, 'ff'.repeat(32), c0.toUpperCase(), c0.slice(0, -2), c0 + '00', '', '0x' + c0.slice(2),
    ' ' + c0.slice(1), c0.slice(0, -2) + '  ', c0.slice(0, -1) + 'g', BigInt('0x' + c0), 5, null, undefined, true,
    Uint8Array.from(c0.match(/../g), (h) => parseInt(h, 16)),
    String.fromCharCode(0x661).repeat(64), // 64 digits, none of them ASCII
    [c0], { c: c0 },
  ];
  // an all-digit string in upper case does not exist; make sure the upper-case one differs
  assert.notEqual(c0.toUpperCase(), c0);
  const badImages = [
    image.toUpperCase(), image.slice(0, -2), image + '00', '', '04' + image.slice(2), '00' + image.slice(2),
    '02' + '00'.repeat(31) + '05', // x = 5 is not on the curve
    '02' + 'ff'.repeat(32), // x >= P
    '04' + hex32(G.x) + hex32(G.y), // uncompressed
    ' ' + image.slice(1), null, undefined, 5, true, good.keyImage.toBytes(), [image], c0, good.keyImage,
  ];
  const badLists = [
    [], null, undefined, s.join(''), { 0: s[0] }, { 0: s[0], length: 1 }, s[0], 4, [s], new Set(s),
    Array(MAX_RING_SIZE + 1).fill(s[0]),
  ];
  const without = (key) => Object.fromEntries(Object.entries(obj).filter(([k]) => k !== key));
  const badObjects = [
    null, undefined, [], 'x', 5, true, Object.entries(obj), canonicalBytes(obj), good, new Map(Object.entries(obj)),
    {},
    without('c0'), without('key_image'), without('s'),
    { ...obj, extra: zero },
    { ...obj, responses: s },
    { c0, key_image: image, S: s },
    { c: c0, key_image: image, s },
    { c0, keyImage: image, s },
    ...badScalars.map((bad) => ({ ...obj, c0: bad })),
    ...badImages.map((bad) => ({ ...obj, key_image: bad })),
    ...badLists.map((bad) => ({ ...obj, s: bad })),
    ...badScalars.flatMap((bad) => [0, 3].map((position) => ({ ...obj, s: replaceAt(s, position, bad) }))),
  ];
  badObjects.forEach((bad, number) => {
    assert.throws(() => RingSignature.fromObj(bad), (error) => {
      assert.ok(error.name === 'CryptoError' || error.name === 'InvalidPoint' || error.name === 'InvalidProof',
        `bad object number ${number}: ${error.name}: ${error.message}`);
      return true;
    });
    throwsCrypto(() => RingSignature.fromObj(bad));
  });
  for (const bad of badImages) throwsCrypto(() => RingSignature.fromObj({ ...obj, key_image: bad }), InvalidPoint);
  assert.ok(RingSignature.fromObj(obj).equals(good)); // none of the above mutated the original
});

test('decoding checks the expected size', () => {
  const obj = good.toObj();
  for (const size of [1, 3, 5, MAX_RING_SIZE]) throwsCrypto(() => RingSignature.fromObj(obj, size));
  for (const size of [0, -1, -4, MAX_RING_SIZE + 1, true, '4', 4.5, [4], 4n, NaN, Infinity, {}]) {
    throwsCrypto(() => RingSignature.fromObj(obj, size));
  }
  const largest = { ...obj, s: Array(MAX_RING_SIZE).fill(obj.s[0]) };
  assert.equal(RingSignature.fromObj(largest, MAX_RING_SIZE).responses.length, MAX_RING_SIZE);
  // the list is size-checked before any entry is read
  const junk = { ...obj, s: Array(5).fill('not hex') };
  assert.throws(() => RingSignature.fromObj(junk, 4), /another ring size/);
});

test('only decodable signatures can be encoded', () => {
  const s = Array.from(good.responses);
  const head = s.slice(0, 3);
  const unencodable = [
    { keyImage: INFINITY },
    { keyImage: null },
    { keyImage: good.keyImage.toHex() },
    { c0: 0n },
    { c0: N },
    { c0: -1n },
    { c0: true },
    { c0: 5 },
    { responses: [] },
    { responses: null },
    { responses: [...head, 0n] },
    { responses: [...head, s[3] + N] },
    { responses: [...head, true] },
    { responses: [...head, 7] },
    { responses: Array(MAX_RING_SIZE / 4).fill(s).flat().concat(s.slice(0, 1)) },
  ];
  for (const changes of unencodable) throwsCrypto(() => withFields(good, changes).toObj());
  assert.equal(withFields(good, { responses: Array(MAX_RING_SIZE / 4).fill(s).flat() }).toObj().s.length, 1024);
});

// -- anonymity sanity checks -------------------------------------------------------

test('nothing deterministic marks the signer position', () => {
  const ring = KEYS.slice(0, 3);
  const rounds = 20;
  const c0s = [];
  const own = []; // the response at the signer's position
  const simulated = []; // the responses everywhere else
  for (let position = 0; position < 3; position++) {
    const image = keyImage(SECRETS[position], TAG);
    let signature;
    for (let round = 0; round < rounds; round++) {
      signature = sign(MSG, ring, SECRETS[position], TAG);
      assert.ok(signature.keyImage.equals(image));
      c0s.push(signature.c0);
      own.push(signature.responses[position]);
      signature.responses.forEach((s, i) => {
        if (i !== position) simulated.push(s);
      });
    }
    assert.equal(verify(MSG, ring, signature, TAG), true);
  }
  // Same key, ring, message and tag every time, yet no scalar ever comes back,
  // at any position: nothing is derived from the statement alone.
  const everything = [...c0s, ...own, ...simulated];
  assert.equal(everything.length, 3 * rounds * 4);
  assert.equal(new Set(everything).size, everything.length);
  // The signer's response is spread like a simulated one: both halves of the
  // range and both parities turn up.  (A fair coin misses these bounds less
  // than once in 10**8 runs.)
  for (const [sample, low, high] of [[c0s, 8, 52], [own, 8, 52], [simulated, 24, 96]]) {
    const upper = sample.filter((value) => value > N / 2n).length;
    const odd = sample.filter((value) => value & 1n).length;
    assert.ok(low <= upper && upper <= high, `upper half ${upper} of ${sample.length}`);
    assert.ok(low <= odd && odd <= high, `odd ${odd} of ${sample.length}`);
  }
});

test('nonce and simulated responses come from the right sources', () => {
  // Changed by the review.  This test asserted that the other members'
  // responses are drawn straight from the generator (one derived nonce, four
  // drawn scalars).  That design names the signer when the generator is stuck
  // or predictable (see "Signer anonymity" in ring.mjs), so the signer now
  // derives them the way the Python signer does and draws nothing itself.
  const drawn = [];
  const derived = [];
  const counting = _withSources({
    challenge: sigma.challenge,
    deriveNonce: (secret, tag, ...parts) => {
      const value = sigma.deriveNonce(secret, tag, ...parts);
      derived.push({ secret, tag, parts, value });
      return value;
    },
    randomScalar: () => {
      drawn.push(randomScalar());
      return drawn[drawn.length - 1];
    },
  });
  const ring = KEYS.slice(0, 5);
  for (let position = 0; position < 5; position++) {
    drawn.length = 0;
    derived.length = 0;
    const signature = counting.sign(MSG, ring, SECRETS[position], TAG);
    assert.equal(drawn.length, 0);
    assert.deepEqual(derived.map((item) => item.tag), ['lsag', ...Array(4).fill('lsag/sim-response')]);
    assert.ok(derived.every((item) => item.secret === SECRETS[position]));
    // every derivation covers the statement (ring digest, link tag, key image, message) and the attempt number
    const statement = [ringDigest(ring), TAG, signature.keyImage.toBytes(), MSG];
    assert.deepEqual(derived[0].parts, [...statement, be32(0)]);
    // the others are answered in walking order, each under its own position
    const order = [1, 2, 3, 4].map((step) => (position + step) % 5);
    derived.slice(1).forEach((item, n) => {
      assert.deepEqual(item.parts, [...statement, be32(0), be32(order[n])]);
      assert.equal(signature.responses[order[n]], item.value);
    });
    // the signer's response closes the ring with exactly the derived nonce
    const cs = refChallenges(MSG, ring, signature, TAG);
    assert.equal(modN(signature.responses[position] + cs[position] * SECRETS[position]), derived[0].value);
    assert.equal(verify(MSG, ring, signature, TAG), true);
  }
});

test('the nonce covers the whole statement when the generator is stuck', () => {
  // If the nonce repeated while the challenge changed, two signatures would
  // give away the secret key: x = (s - s') / (c' - c).
  const rigged = _withSources({ challenge: sigma.challenge, deriveNonce: sigma.deriveNonce, randomScalar: () => 7n });
  const x = SECRETS[0];

  function nonce(message, ring, tag) {
    const signature = withRandom(stuck(0x00), () => rigged.sign(message, ring, x, tag));
    const position = ring.findIndex((member) => member.equals(KEYS[0]));
    const cs = refChallenges(message, ring, signature, tag);
    assert.equal(cs[cs.length - 1], cs[0]);
    return modN(signature.responses[position] + cs[position] * x);
  }

  const reference = nonce(MSG, KEYS.slice(0, 2), TAG);
  assert.equal(nonce(MSG, KEYS.slice(0, 2), TAG), reference); // the generator really is stuck
  const variations = [
    nonce(append(MSG, 0x21), KEYS.slice(0, 2), TAG),
    nonce(MSG, KEYS.slice(0, 2), OTHER_TAG),
    nonce(MSG, [KEYS[0], KEYS[2]], TAG),
    nonce(MSG, [KEYS[1], KEYS[0]], TAG),
    nonce(MSG, KEYS.slice(0, 3), TAG),
  ];
  assert.equal(new Set([reference, ...variations]).size, 6);
  // and the secret key itself is part of it
  const other = withRandom(stuck(0x00), () => rigged.sign(MSG, KEYS.slice(0, 2), SECRETS[1], TAG));
  const cs = refChallenges(MSG, KEYS.slice(0, 2), other, TAG);
  assert.notEqual(modN(other.responses[1] + cs[1] * SECRETS[1]), reference);
});

// -- what happens if the hash ever returns zero --------------------------------------

test('zero challenges are rejected', () => {
  const real = sigma.challenge;
  const base = linkBase(TAG);
  const ring = KEYS.slice(0, 2);
  const image = base.mul(randomScalar()); // the forger holds no ring key
  const k = randomScalar();
  const closing = [toHex(baseMul(k).toBytes()), toHex(base.mul(k).toBytes())];

  /** A hash that is zero everywhere except on the forger's own commitments. */
  const riggedChallenge = (tag, ...parts) => {
    const last = parts.slice(-2).map(toHex);
    return last[0] === closing[0] && last[1] === closing[1] ? real(tag, ...parts) : 0n;
  };
  const rigged = _withSources({ challenge: riggedChallenge, deriveNonce: sigma.deriveNonce, randomScalar });
  const c0 = real('lsag', ringDigest(ring), TAG, image.toBytes(), MSG, baseMul(k).toBytes(), base.mul(k).toBytes());
  const forged = new RingSignature(image, c0, [randomScalar(), k]);
  // The bare equations are satisfied under the rigged hash: c_0 --> 0 --> c_0 ...
  const walk = [forged.c0];
  ring.forEach((member, i) => {
    const s = forged.responses[i];
    const c = walk[walk.length - 1];
    walk.push(riggedChallenge('lsag', ringDigest(ring), TAG, image.toBytes(), MSG,
      G.mul(s).add(member.mul(c)).toBytes(), base.mul(s).add(image.mul(c)).toBytes()));
  });
  assert.deepEqual(walk, [c0, 0n, c0]);
  // ... the zero challenge is what stops it
  assert.equal(rigged.verify(MSG, ring, forged, TAG), false);

  // ring of one: c0 = 0 would take both the key and the image out of the check
  const zero = _withSources({ challenge: () => 0n, deriveNonce: sigma.deriveNonce, randomScalar });
  const lone = new RingSignature(image, 0n, [randomScalar()]);
  assert.equal(zero.verify(MSG, KEYS.slice(0, 1), lone, TAG), false);
  // and a non-zero c0 cannot be matched by a hash that is always zero
  assert.equal(zero.verify(MSG, KEYS.slice(0, 1), new RingSignature(image, 5n, [randomScalar()]), TAG), false);
});

test('sign starts again after a zero challenge', () => {
  for (const zeroCall of [1, 2, 3, 4]) {
    let calls = 0;
    const rigged = _withSources({
      challenge: (tag, ...parts) => {
        calls += 1;
        return calls === zeroCall ? 0n : sigma.challenge(tag, ...parts);
      },
      deriveNonce: sigma.deriveNonce,
      randomScalar,
    });
    const signature = rigged.sign(MSG, RING4, SECRETS[1], TAG);
    assert.equal(calls, zeroCall + 4); // the spoiled attempt was dropped, then four clean steps
    for (const value of [signature.c0, ...signature.responses]) assert.ok(value > 0n && value < N);
    assert.equal(refVerify(MSG, RING4, signature, TAG), true);
    assert.equal(verify(MSG, RING4, signature, TAG), true);
  }
});

test('sign starts again after a zero response', () => {
  const x = SECRETS[0];
  const fixed = 0x1234567n;
  let challenges = 0;
  let nonces = 0;
  const rigged = _withSources({
    challenge: (tag, ...parts) => {
      challenges += 1;
      return challenges === 1 ? fixed : sigma.challenge(tag, ...parts);
    },
    deriveNonce: (secret, tag, ...parts) => {
      nonces += 1;
      return nonces === 1 ? (fixed * x) % N : sigma.deriveNonce(secret, tag, ...parts);
    },
    randomScalar,
  });
  const signature = rigged.sign(MSG, KEYS.slice(0, 1), x, TAG); // first attempt: s = k - c*x = 0
  assert.ok(nonces === 2 && challenges === 2);
  assert.notEqual(signature.responses[0], 0n);
  assert.ok(refVerify(MSG, KEYS.slice(0, 1), signature, TAG) && verify(MSG, KEYS.slice(0, 1), signature, TAG));
});

test('the test hook is not part of the public API', () => {
  assert.equal(index.ring._withSources, undefined);
  assert.ok(index.ring.sign === sign && index.ring.verify === verify);
  assert.ok(Object.isFrozen(index.ring));
});

// -- large rings -------------------------------------------------------------------

function largeRing(size, position) {
  const secret = SECRETS[7];
  const ring = chain(size - 1, hashToPoint('test/ring/filler', be32(size)));
  ring.splice(position, 0, KEYS[7]);
  return [ring, secret];
}

// Like the tests marked `slow` in tests/unit/test_ring.py, the two largest
// rings run only on request: MEDIVOTE_SLOW=1 node --test web/tests/
const SLOW = process.env.MEDIVOTE_SLOW === '1';
const slowOnly = SLOW ? {} : { skip: 'set MEDIVOTE_SLOW=1 to run (about 8 s)' };

function checkLargeRing(size, position) {
  const [ring, secret] = largeRing(size, position);
  const signature = sign(MSG, ring, secret, TAG);
  assert.equal(signature.responses.length, size);
  assert.ok(signature.keyImage.equals(keyImage(secret, TAG)));
  assert.equal(verify(MSG, ring, signature, TAG), true);
  const decoded = RingSignature.fromObj(canonicalLoads(canonicalBytes(signature.toObj())), size);
  assert.ok(decoded.equals(signature));
  assert.equal(verify(append(MSG, 0x21), ring, signature, TAG), false);
  const swapped = Array.from(ring);
  [swapped[10], swapped[11]] = [swapped[11], swapped[10]];
  assert.equal(verify(MSG, swapped, signature, TAG), false);
  const last = (signature.responses[size - 1] % (N - 1n)) + 1n; // another valid scalar
  const changed = withFields(signature, { responses: replaceAt(signature.responses, -1, last) });
  assert.equal(verify(MSG, ring, changed, TAG), false);
}

test('ring of 64', () => checkLargeRing(64, 40));

test('ring of 256', slowOnly, () => checkLargeRing(256, 200));

test('ring of maximum size', slowOnly, () => {
  const [ring, secret] = largeRing(MAX_RING_SIZE, MAX_RING_SIZE - 1);
  const signature = sign(MSG, ring, secret, TAG);
  assert.equal(signature.responses.length, MAX_RING_SIZE);
  assert.equal(verify(MSG, ring, signature, TAG), true);
  assert.ok(RingSignature.fromObj(signature.toObj(), MAX_RING_SIZE).equals(signature));
});
