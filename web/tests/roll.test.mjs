// roll.mjs against the Python node (tests/vectors/ballot_v1.json) and against its own rules.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { fromHex, toHex } from '../js/medivote/codec.mjs';
import { ValidationError } from '../js/medivote/election.mjs';
import { CryptoError } from '../js/medivote/errors.mjs';
import { G, INFINITY, N, Point, baseMul, scalarFromHex } from '../js/medivote/group.mjs';
import {
  MAX_RING_INDEX,
  RollEntry,
  assignRings,
  checkRingSize,
  checkSecret,
  decodeRingSignature,
  isRingIndex,
  isUsablePoint,
  maxRingMembers,
  minRingMembers,
  provePossession,
  ringMembers,
  ringOf,
  rollDigest,
  verifyPossession,
} from '../js/medivote/roll.mjs';
import { SigmaProof } from '../js/medivote/sigma.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const vectorsFile =
  process.env.MEDIVOTE_BALLOT_VECTORS || join(here, '..', '..', 'tests', 'vectors', 'ballot_v1.json');
const DOCUMENT = JSON.parse(readFileSync(vectorsFile, 'utf8'));
const D = DOCUMENT.deterministic;
const FIXTURES = new Map(D.elections.fixtures.map((fixture) => [fixture.name, fixture]));

const invalid = (fn) => assert.throws(fn, (error) => error instanceof ValidationError);
const points = (list) => list.map((hex) => Point.fromHex(hex));
const hexRings = (rings) => rings.map((ring) => ring.map((key) => key.toHex()));
const EID = fromHex(D.roll.cases[0].election_id);
const KEYS = points(D.roll.cases[D.roll.cases.length - 2].roll);

test('roll: digests and rings agree with Python for every roll and ring size', () => {
  assert.ok(D.roll.cases.length >= 10);
  for (const item of D.roll.cases) {
    const roll = points(item.roll);
    const electionId = fromHex(item.election_id);
    assert.equal(toHex(rollDigest(roll)), item.digest);
    const rings = assignRings(electionId, roll, item.ring_size);
    assert.deepEqual(hexRings(rings), item.rings, `${roll.length} keys, ring size ${item.ring_size}`);
    // Every key is in exactly one ring, and every ring has a legal size.
    assert.deepEqual(hexRings(rings).flat().sort(), [...item.roll].sort());
    for (const ring of rings) {
      assert.ok(ring.length >= 2 && ring.length <= maxRingMembers(item.ring_size));
      if (roll.length >= item.ring_size) assert.ok(ring.length >= minRingMembers(item.ring_size));
      assert.notEqual(ringMembers(ring, item.ring_size), null);
    }
  }
});

test('roll: the fixtures of the ballot vectors have the rings Python computed', () => {
  for (const fixture of FIXTURES.values()) {
    const roll = points(fixture.roll);
    const electionId = fromHex(fixture.election_id);
    const rings = assignRings(electionId, roll, fixture.config.ring_size);
    assert.deepEqual(hexRings(rings), fixture.rings);
    assert.equal(toHex(rollDigest(roll)), fixture.roll_digest);
    assert.deepEqual(roll.map((key) => ringOf(rings, key)), fixture.ring_of);
    fixture.voter_secrets.forEach((secret, index) => {
      assert.equal(baseMul(scalarFromHex(secret)).toHex(), fixture.roll[index]);
    });
    invalid(() => ringOf(rings, baseMul(scalarFromHex(fixture.outsider_secret))));
  }
});

test('roll: rings do not depend on the order of the roll, but do depend on its content and the election', () => {
  const rings = hexRings(assignRings(EID, KEYS, 5));
  assert.deepEqual(hexRings(assignRings(EID, [...KEYS].reverse(), 5)), rings);
  assert.deepEqual(hexRings(assignRings(EID, [...KEYS.slice(7), ...KEYS.slice(0, 7)], 5)), rings);
  assert.equal(toHex(rollDigest([...KEYS].reverse())), toHex(rollDigest(KEYS)));
  assert.equal(toHex(rollDigest([...KEYS, KEYS[0]])), toHex(rollDigest(KEYS))); // a set: repeats do not count
  assert.notEqual(toHex(rollDigest(KEYS.slice(1))), toHex(rollDigest(KEYS)));
  const other = Uint8Array.from(EID);
  other[0] ^= 1;
  assert.notDeepEqual(hexRings(assignRings(other, KEYS, 5)), rings);
  assert.notDeepEqual(hexRings(assignRings(EID, KEYS.slice(1), 5)).flat().slice(0, 5), rings.flat().slice(0, 5));
});

test('roll: ring size limits', () => {
  const table = [[2, 2, 3], [3, 2, 4], [4, 2, 5], [5, 3, 7], [8, 4, 11], [16, 8, 23], [255, 128, 382], [256, 128, 383]];
  for (const [size, low, high] of table) {
    assert.equal(minRingMembers(size), low);
    assert.equal(maxRingMembers(size), high);
    assert.equal(checkRingSize(size), size);
  }
  for (const size of [1, 0, -1, 257, 2.5, '4', null, undefined, true, 4n, Number.NaN]) {
    invalid(() => checkRingSize(size));
    invalid(() => minRingMembers(size));
    invalid(() => maxRingMembers(size));
  }
  // A single left-over key joins the previous ring: no ring of one, ever.
  const rings = assignRings(EID, KEYS.slice(0, 5), 2);
  assert.deepEqual(rings.map((ring) => ring.length), [2, 3]);
  assert.deepEqual(assignRings(EID, KEYS.slice(0, 3), 8).map((ring) => ring.length), [3]);
});

test('roll: assignRings and rollDigest refuse invalid arguments', () => {
  invalid(() => assignRings(EID, KEYS.slice(0, 1), 4));
  invalid(() => assignRings(EID, [], 4));
  invalid(() => assignRings(EID, [KEYS[0], KEYS[1], KEYS[0]], 4));
  invalid(() => assignRings(EID, [KEYS[0], INFINITY], 4));
  invalid(() => assignRings(EID, [KEYS[0], KEYS[1].toHex()], 4));
  invalid(() => assignRings(EID, new Set(KEYS), 4));
  invalid(() => assignRings(EID, 'keys', 4));
  invalid(() => assignRings(EID, KEYS, 1));
  invalid(() => assignRings(EID, KEYS, 257));
  invalid(() => assignRings(EID.subarray(1), KEYS, 4));
  invalid(() => assignRings(toHex(EID), KEYS, 4));
  invalid(() => rollDigest([KEYS[0], INFINITY]));
  invalid(() => rollDigest([KEYS[0], null]));
  invalid(() => rollDigest('keys'));
});

test('roll: ringOf and ringMembers', () => {
  const rings = assignRings(EID, KEYS, 5);
  KEYS.forEach((key) => {
    const index = ringOf(rings, key);
    assert.ok(rings[index].some((member) => member.equals(key)));
  });
  invalid(() => ringOf(rings, INFINITY));
  invalid(() => ringOf(rings, KEYS[0].toHex()));
  invalid(() => ringOf('rings', KEYS[0]));
  invalid(() => ringOf([rings[0], 'ring'], G.mul(12345n)));
  invalid(() => ringOf([], KEYS[0]));
  const ring = rings[0];
  assert.equal(ringMembers(ring, 5).length, ring.length);
  assert.notEqual(ringMembers(ring, 5), ring); // a copy
  assert.equal(ringMembers([ring[0]], 5), null); // a ring of one identifies its signer
  assert.equal(ringMembers([], 5), null);
  assert.equal(ringMembers([ring[0], ring[0]], 5), null);
  assert.equal(ringMembers([ring[0], INFINITY], 5), null);
  assert.equal(ringMembers([ring[0], ring[1].toHex()], 5), null);
  assert.equal(ringMembers(new Set(ring), 5), null);
  assert.equal(ringMembers('ring', 5), null);
  assert.equal(ringMembers(KEYS.slice(0, 7), 5).length, 7); // a full ring plus a merged remainder
  assert.equal(ringMembers(KEYS.slice(0, 8), 5), null); // larger than any ring of this election
});

test('roll: registrations made in Python verify here; tampered ones and other elections do not', () => {
  const registrations = DOCUMENT.ballots.registrations;
  assert.ok(registrations.length >= 4);
  for (const item of registrations) {
    const fixture = FIXTURES.get(item.election);
    const electionId = fromHex(fixture.election_id);
    const entry = RollEntry.fromObj(item.entry);
    assert.equal(entry.public.toHex(), fixture.roll[item.voter]);
    assert.equal(verifyPossession(entry.public, entry.proof, electionId), true);
    assert.equal(verifyPossession(entry.public, entry.proof, fromHex(item.other_election_id)), false);
    assert.deepEqual(entry.toObj(), item.entry);
    for (const bad of item.invalid) {
      const wrong = RollEntry.fromObj(bad);
      assert.equal(verifyPossession(wrong.public, wrong.proof, electionId), false);
    }
  }
});

test('roll: a registration made here verifies, and only for its key and election', () => {
  const fixture = FIXTURES.get('ranked4');
  const electionId = fromHex(fixture.election_id);
  const secret = scalarFromHex(fixture.voter_secrets[3]);
  const publicKey = baseMul(secret);
  const proof = provePossession(secret, electionId);
  assert.equal(verifyPossession(publicKey, proof, electionId), true);
  const again = provePossession(secret, electionId);
  assert.notEqual(again.s, proof.s); // hedged nonce: never the same proof twice
  const other = Uint8Array.from(electionId);
  other[31] ^= 1;
  assert.equal(verifyPossession(publicKey, proof, other), false);
  assert.equal(verifyPossession(publicKey.add(G), proof, electionId), false);
  assert.equal(verifyPossession(publicKey, new SigmaProof(proof.c, (proof.s + 1n) % N), electionId), false);
  assert.equal(verifyPossession(publicKey, new SigmaProof((proof.c + 1n) % N, proof.s), electionId), false);
  assert.equal(verifyPossession(INFINITY, proof, electionId), false);
  assert.equal(verifyPossession(publicKey, proof, electionId.subarray(1)), false);
  assert.equal(verifyPossession(publicKey, proof, toHex(electionId)), false);
  assert.equal(verifyPossession(publicKey, proof.toDict(), electionId), false);
  assert.equal(verifyPossession(publicKey, null, electionId), false);
  assert.equal(verifyPossession(publicKey.toHex(), proof, electionId), false);
  const entry = new RollEntry(publicKey, proof);
  const decoded = RollEntry.fromObj(JSON.parse(JSON.stringify(entry.toObj())));
  assert.equal(verifyPossession(decoded.public, decoded.proof, electionId), true);
  // No error message or encoding ever carries the secret.
  assert.ok(!JSON.stringify(entry.toObj()).includes(fixture.voter_secrets[3]));
  invalid(() => provePossession(secret, electionId.subarray(1)));
  for (const bad of [0n, N, -1n, N + 1n, 5, '5', null, true]) {
    assert.throws(() => provePossession(bad, electionId), (error) => error instanceof CryptoError);
    assert.throws(() => checkSecret(bad), (error) => error instanceof CryptoError);
  }
  assert.equal(checkSecret(N - 1n), N - 1n);
});

test('roll: roll entries decode strictly', () => {
  const good = DOCUMENT.ballots.registrations[0].entry;
  for (const bad of [
    null,
    [],
    'entry',
    { public: good.public },
    { ...good, extra: 1 },
    { ...good, public: good.public.toUpperCase() },
    { ...good, public: '00'.repeat(33) },
    { ...good, public: good.public.slice(2) },
    { ...good, proof: { c: good.proof.c } },
    { ...good, proof: { c: good.proof.c, s: 'f'.repeat(64) } },
    { ...good, proof: [good.proof.c, good.proof.s] },
  ]) {
    invalid(() => RollEntry.fromObj(bad));
  }
  invalid(() => new RollEntry(INFINITY, SigmaProof.fromDict(good.proof)).toObj());
  invalid(() => new RollEntry(Point.fromHex(good.public), good.proof).toObj());
  invalid(() => new RollEntry(Point.fromHex(good.public), new SigmaProof(N, 1n)).toObj());
});

test('roll: ring signatures are decoded only for ring sizes the election can have', () => {
  const signature = DOCUMENT.ballots.cases[0].ballot.signature;
  const sized = (count) => ({ ...signature, s: Array.from({ length: count }, () => signature.s[0]) });
  assert.equal(decodeRingSignature(sized(2), 3).responses.length, 2);
  assert.equal(decodeRingSignature(sized(4), 3).responses.length, 4);
  invalid(() => decodeRingSignature(sized(5), 3)); // larger than a full ring plus a remainder
  invalid(() => decodeRingSignature(sized(1), 3)); // a ring of one
  invalid(() => decodeRingSignature(sized(0), 3));
  invalid(() => decodeRingSignature({ ...signature, s: 'ss' }, 3));
  invalid(() => decodeRingSignature({ ...signature, s: { length: 3 } }, 3));
  invalid(() => decodeRingSignature(null, 3));
  invalid(() => decodeRingSignature([signature], 3));
  invalid(() => decodeRingSignature({ ...sized(3), extra: 1 }, 3));
  invalid(() => decodeRingSignature({ ...sized(3), c0: '00'.repeat(32) }, 3));
  invalid(() => decodeRingSignature({ ...sized(3), key_image: '00'.repeat(33) }, 3));
  invalid(() => decodeRingSignature(sized(3), 1));
});

test('roll: ring indices and usable points', () => {
  for (const good of [0, 1, MAX_RING_INDEX]) assert.equal(isRingIndex(good), true);
  for (const bad of [-1, MAX_RING_INDEX + 1, 1.5, '1', 1n, true, null, undefined, Number.NaN]) {
    assert.equal(isRingIndex(bad), false);
  }
  assert.equal(isUsablePoint(G), true);
  assert.equal(isUsablePoint(INFINITY), false);
  assert.equal(isUsablePoint(G.toHex()), false);
  assert.equal(isUsablePoint(null), false);
});
