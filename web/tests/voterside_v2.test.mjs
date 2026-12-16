// The voter's side against tests/vectors/voterside_v2.json, a file the Python
// code makes (tools/gen_ballot_vectors.py) and that holds nothing random:
//
// * hedged encryption randomness: with the random number generator stuck on
//   one byte, this code must produce the same randomness, ciphertexts, sealed
//   boxes and whole ballots as Python with its generator stuck the same way;
// * the text rules for titles, candidate names and trustee names;
// * seeded ring order, roll key ids, and rolls with a key and its negation;
// * objects that only look like crypto values (made without the constructor)
//   are refused by the protocol modules.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  RankedBallot,
  ballotContext,
  castRankedBallot,
  sealHedge,
  verifyRankedBallot,
} from '../js/medivote/ballot.mjs';
import { SetMembershipProof } from '../js/medivote/bitproof.mjs';
import { fromHex, toHex } from '../js/medivote/codec.mjs';
import { ElectionConfig, ValidationError, comparisonKey } from '../js/medivote/election.mjs';
import * as elgamal from '../js/medivote/elgamal.mjs';
import { Ciphertext } from '../js/medivote/elgamal.mjs';
import { CryptoError } from '../js/medivote/errors.mjs';
import { G, N, Point, baseMul, scalarFromHex, scalarToHex } from '../js/medivote/group.mjs';
import * as kem from '../js/medivote/kem.mjs';
import {
  PairwiseBallot,
  castPairwiseBallot,
  encryptionHedges,
  verifyPairwiseBallot,
} from '../js/medivote/pairwise.mjs';
import { RingSignature, keyImage } from '../js/medivote/ring.mjs';
import {
  RING_SEED_BYTES,
  RollEntry,
  assignRings,
  checkRingSeed,
  provePossession,
  rollKeyId,
} from '../js/medivote/roll.mjs';
import { SigmaProof } from '../js/medivote/sigma.mjs';
import { rejectsCrypto, stuck, throwsCrypto, withRandom } from './helpers.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const vectors = (name) => JSON.parse(readFileSync(join(here, '..', '..', 'tests', 'vectors', name), 'utf8'));
const V2 = vectors(process.env.MEDIVOTE_VOTERSIDE_VECTORS || 'voterside_v2.json');
const V1 = vectors('ballot_v1.json').deterministic;

const invalid = (fn) => assert.throws(fn, (error) => error instanceof ValidationError);

function loadFixture(raw) {
  const config = ElectionConfig.fromObj(raw.config);
  const roll = raw.roll.map((hex) => Point.fromHex(hex));
  return {
    name: raw.name,
    config,
    pairwise: config.ballotMode === 'pairwise',
    electionId: config.electionId,
    electionKey: Point.fromHex(raw.election_key),
    secrets: raw.voter_secrets.map((hex) => scalarFromHex(hex)),
    rings: assignRings(config.electionId, roll, config.ringSize),
  };
}

const FIXTURES = new Map(V1.elections.fixtures.map((raw) => [raw.name, loadFixture(raw)]));
const H = V2.hedge;

/** Count the calls of the platform generator while `fn` runs with it stuck on `byte`. */
function countingStuck(byte, fn) {
  let calls = 0;
  const result = withRandom((array) => {
    calls += 1;
    array.fill(byte);
  }, fn);
  return [result, () => calls];
}

// -- hedged encryption randomness ------------------------------------------------------

test('hedge: the vectors are there and cover every stuck byte', () => {
  assert.equal(V2.version, 2);
  assert.deepEqual(H.stuck_bytes, [0x00, 0x5a, 0xff]);
  assert.ok(H.encryptions.length >= 100 && H.boxes.length >= 18 && H.ballots.length >= 21);
  for (const byte of H.stuck_bytes) {
    assert.ok(H.ballots.some((c) => c.stuck === byte && 'box' in c.ballot));
    assert.ok(H.ballots.some((c) => c.stuck === byte && 'ciphertexts' in c.ballot));
  }
});

test('hedge: ElGamal with a stuck generator gives the randomness and ciphertext Python gives', () => {
  for (const item of H.encryptions) {
    const key = Point.fromHex(item.key);
    const hedge = fromHex(item.hedge);
    const message = BigInt(item.message);
    const [ct, r] = withRandom(stuck(item.stuck), () => elgamal.encrypt(key, message, null, hedge));
    assert.equal(scalarToHex(r), item.randomness, item.why);
    assert.deepEqual(ct.toObj(), item.ciphertext, item.why);
    assert.equal(withRandom(stuck(item.stuck), () => elgamal.hedgedRandomness(hedge, key, message)), r);
    // The ciphertext really is an encryption of the message under r.
    assert.ok(ct.equals(elgamal.encrypt(key, message, r)[0]));
  }
});

test('hedge: with a stuck generator no two messages, slots or keys share r, and r is not the bare draw', () => {
  const K = baseMul(7n);
  const hedges = [0, 1, 2].map((i) => new Uint8Array(32).fill(i + 1));
  for (const byte of [0x00, 0x01, 0x5a, 0xff]) {
    const seen = new Set();
    for (const key of [K, baseMul(11n)]) {
      for (const hedge of hedges) {
        for (const message of [0n, 1n]) {
          const [ct, r] = withRandom(stuck(byte), () => elgamal.encrypt(key, message, null, hedge));
          assert.ok(r > 0n && r < N);
          assert.ok(!seen.has(r), 'randomness shared between two encryptions');
          seen.add(r);
          assert.ok(ct.a.equals(G.mul(r)));
          // Stuck means stuck: the same inputs give the same ciphertext again.
          assert.ok(ct.equals(withRandom(stuck(byte), () => elgamal.encrypt(key, message, null, hedge))[0]));
        }
      }
    }
    // What the unhedged path would have used (when 32 stuck bytes are a scalar at all).
    if (byte === 0x01 || byte === 0x5a) {
      const bare = withRandom(stuck(byte), () => elgamal.encrypt(K, 0n))[1];
      assert.ok(!seen.has(bare));
    }
  }
  // The difference of two ciphertexts no longer shows the difference of the
  // messages: without the hedge b1 - b0 is exactly 1 * G.
  const [zero] = withRandom(stuck(0x01), () => elgamal.encrypt(K, 0n, null, hedges[0]));
  const [one] = withRandom(stuck(0x01), () => elgamal.encrypt(K, 1n, null, hedges[0]));
  assert.ok(!one.b.sub(zero.b).equals(G));
  assert.ok(!one.a.equals(zero.a));
  const [bareZero] = withRandom(stuck(0x01), () => elgamal.encrypt(K, 0n));
  const [bareOne] = withRandom(stuck(0x01), () => elgamal.encrypt(K, 1n));
  assert.ok(bareOne.b.sub(bareZero.b).equals(G)); // the leak the hedge removes
});

test('hedge: a healthy generator still decides: two hedged encryptions of one thing differ', () => {
  const K = baseMul(7n);
  const hedge = new Uint8Array(32).fill(9);
  const [first, r1] = elgamal.encrypt(K, 1n, null, hedge);
  const [second, r2] = elgamal.encrypt(K, 1n, null, hedge);
  assert.notEqual(r1, r2);
  assert.ok(!first.equals(second));
  assert.equal(elgamal.decrypt(7n, first, 3n), 1n);
  // The hedged path draws fresh bytes (exactly one 32-byte draw when the hash is not zero).
  const [, calls] = countingStuck(0x33, () => elgamal.encrypt(K, 1n, null, hedge));
  assert.equal(calls(), 1);
});

test('hedge: ElGamal refuses unusable hedge material, and a hedge together with fixed randomness', () => {
  const K = baseMul(7n);
  const hedge = new Uint8Array(32).fill(9);
  for (const bad of [new Uint8Array(0), new Uint8Array(31), new Uint8Array(1025), 'x'.repeat(32), 5, 5n, {}, [1, 2, 3], true]) {
    throwsCrypto(() => elgamal.encrypt(K, 1n, null, bad));
    throwsCrypto(() => elgamal.hedgedRandomness(bad, K, 1n));
  }
  throwsCrypto(() => elgamal.encrypt(K, 1n, 5n, hedge));
  throwsCrypto(() => elgamal.hedgedRandomness(hedge, K, 1));
  throwsCrypto(() => elgamal.hedgedRandomness(hedge, null, 1n));
  assert.equal(elgamal.checkHedge(new Uint8Array(1024)).length, 1024);
  // The material is copied: changing the caller's array afterwards changes nothing.
  const copy = elgamal.checkHedge(hedge);
  hedge[0] ^= 1;
  assert.equal(copy[0], 9);
  // null and undefined both mean "no hedge".
  assert.ok(elgamal.encrypt(K, 1n, 5n, undefined)[0].equals(elgamal.encrypt(K, 1n, 5n, null)[0]));
});

test('hedge: sealing with a stuck generator gives the box Python gives', async () => {
  for (const item of H.boxes) {
    const recipient = Point.fromHex(item.recipient);
    const box = await withRandom(stuck(item.stuck), () =>
      kem.seal(recipient, fromHex(item.plaintext), fromHex(item.context), fromHex(item.hedge)),
    );
    assert.deepEqual(box.toObj(), item.box);
    assert.ok(kem.verifyBox(recipient, box, fromHex(item.context)));
  }
});

test('hedge: a sealed box depends on the hedge, and bad hedge material is refused', async () => {
  const secret = 12345n;
  const K = baseMul(secret);
  const plaintext = Uint8Array.of(0, 2, 1, 0);
  const context = Uint8Array.of(1, 2, 3);
  const frozen = (fn) => withRandom(stuck(0x01), fn);
  const hedgeA = new Uint8Array(32).fill(1);
  const hedgeB = new Uint8Array(32).fill(2);
  const a = await frozen(() => kem.seal(K, plaintext, context, hedgeA));
  const again = await frozen(() => kem.seal(K, plaintext, context, hedgeA));
  const b = await frozen(() => kem.seal(K, plaintext, context, hedgeB));
  const bare = await frozen(() => kem.seal(K, plaintext, context));
  const other = await frozen(() => kem.seal(K, Uint8Array.of(0, 2, 0, 1), context, hedgeA));
  assert.ok(a.equals(again)); // the generator really is stuck
  // Someone who knows the stuck generator's output but not the hedge cannot
  // recompute the ephemeral scalar by guessing the plaintext.
  for (const box of [b, bare, other]) assert.ok(!a.ephemeral.equals(box.ephemeral));
  assert.deepEqual(await kem.openBox(secret, a, context), plaintext);
  assert.deepEqual(await kem.openBox(secret, b, context), plaintext);
  for (const bad of [new Uint8Array(31), new Uint8Array(1025), 'x'.repeat(32), 7, {}, [1], true]) {
    await rejectsCrypto(kem.seal(K, plaintext, context, bad));
  }
  // With a healthy generator two hedged boxes differ.
  const one = await kem.seal(K, plaintext, context, hedgeA);
  const two = await kem.seal(K, plaintext, context, hedgeA);
  assert.ok(!one.ephemeral.equals(two.ephemeral));
});

test('hedge: the hedge material of a ballot is what Python derives', () => {
  for (const item of H.ballots) {
    const fixture = FIXTURES.get(item.election);
    const secret = fixture.secrets[item.voter];
    const image = keyImage(secret, fixture.electionId);
    if (fixture.pairwise) {
      const n = fixture.config.nCandidates;
      assert.deepEqual(encryptionHedges(secret, fixture.electionId, image, n).map(toHex), item.hedges);
      assert.deepEqual(encryptionHedges(secret, fixture.electionId, image, n, 1).map(toHex), item.hedges_second_attempt);
      // One per position, all different, and different again on a second attempt.
      assert.equal(new Set([...item.hedges, ...item.hedges_second_attempt]).size, 2 * item.hedges.length);
    } else {
      assert.deepEqual([toHex(sealHedge(secret, ballotContext(fixture.electionId, image)))], item.hedges);
    }
  }
  const P4 = FIXTURES.get('pairwise4');
  const image = keyImage(P4.secrets[0], P4.electionId);
  // Another voter, another election or another attempt gives other material.
  const mine = encryptionHedges(P4.secrets[0], P4.electionId, image, 4).map(toHex);
  assert.notDeepEqual(encryptionHedges(P4.secrets[1], P4.electionId, image, 4).map(toHex), mine);
  assert.notDeepEqual(encryptionHedges(P4.secrets[0], FIXTURES.get('pairwise3').electionId, image, 4).map(toHex), mine);
  for (const bad of [-1, 256, 1.5, '0', null, 1n]) invalid(() => encryptionHedges(P4.secrets[0], P4.electionId, image, 4, bad));
  throwsCrypto(() => encryptionHedges(0n, P4.electionId, image, 4));
  throwsCrypto(() => sealHedge(N, new Uint8Array(32)));
  invalid(() => sealHedge(5n, 'context'));
});

test('hedge: whole ballots cast with a stuck generator are, byte for byte, the ballots Python casts', async () => {
  for (const item of H.ballots) {
    const fixture = FIXTURES.get(item.election);
    const secret = fixture.secrets[item.voter];
    const cast = fixture.pairwise ? castPairwiseBallot : castRankedBallot;
    const ballot = await withRandom(stuck(item.stuck), () =>
      cast(fixture.config, fixture.electionKey, fixture.rings, secret, item.ranking),
    );
    assert.deepEqual(ballot.toObj(), item.ballot, `${item.election} voter ${item.voter} stuck ${item.stuck}`);
    const verify = fixture.pairwise ? verifyPairwiseBallot : verifyRankedBallot;
    assert.ok(verify(fixture.config, fixture.electionKey, fixture.rings[ballot.ringIndex], ballot));
  }
});

test('hedge: with a stuck generator a pairwise ballot shares no randomness between positions or rankings', () => {
  const fixture = FIXTURES.get('pairwise4');
  const cast = (voter, ranking, byte) =>
    withRandom(stuck(byte), () =>
      castPairwiseBallot(fixture.config, fixture.electionKey, fixture.rings, fixture.secrets[voter], ranking),
    );
  for (const byte of [0x00, 0x01, 0xff]) {
    const first = cast(1, [3, 1, 0, 2], byte);
    const second = cast(1, [3, 1, 2, 0], byte); // candidates 0 and 2 swapped: one bit differs
    const firsts = first.ciphertexts.map((ct) => ct.a.toHex());
    assert.equal(new Set(firsts).size, firsts.length);
    let equal = 0;
    first.ciphertexts.forEach((ct, index) => {
      const other = second.ciphertexts[index];
      if (ct.equals(other)) {
        equal += 1;
      } else {
        // Where the bit differs the randomness differs too, so the difference
        // of the two ciphertexts is not +-G (which would show the bit flipped).
        assert.ok(!ct.a.equals(other.a));
        assert.ok(!ct.b.sub(other.b).equals(G) && !other.b.sub(ct.b).equals(G));
      }
    });
    assert.equal(equal, first.ciphertexts.length - 1); // the documented cost of a dead generator
    // Another voter with the same ranking and the same stuck generator shares nothing.
    const neighbour = cast(2, [3, 1, 0, 2], byte);
    const theirs = new Set(neighbour.ciphertexts.map((ct) => ct.a.toHex()));
    assert.ok(firsts.every((hex) => !theirs.has(hex)));
  }
});

test('hedge: casting never draws a bare scalar (every draw is 32 bytes into a hash with a secret)', async () => {
  for (const name of ['pairwise3', 'ranked4']) {
    const fixture = FIXTURES.get(name);
    const sizes = [];
    const cast = fixture.pairwise ? castPairwiseBallot : castRankedBallot;
    const ranking = fixture.pairwise ? [1, 2, 0] : [2, 0, 3, 1];
    // 0xff repeated is not a scalar: a bare randomScalar() draw would throw here.
    await withRandom(
      (array) => {
        sizes.push(array.length);
        array.fill(0xff);
      },
      () => cast(fixture.config, fixture.electionKey, fixture.rings, fixture.secrets[0], ranking),
    );
    assert.ok(sizes.length > 0 && sizes.every((size) => size === 32));
  }
});

// -- text rules ------------------------------------------------------------------------

function judgeConfig(obj) {
  try {
    const config = ElectionConfig.fromObj(obj);
    config.validate();
    return toHex(config.electionId);
  } catch (error) {
    if (error instanceof ValidationError) return null;
    throw error; // a definition may only ever be refused with ValidationError
  }
}

test('text: titles are judged as Python judges them (invisible characters, noncharacters, fillers)', () => {
  const T = V2.text;
  assert.ok(T.titles.length >= 60);
  for (const item of T.titles) {
    assert.equal(judgeConfig({ ...T.base, title: item.title }), item.election_id, JSON.stringify(item.title));
  }
  assert.ok(T.titles.some((item) => item.election_id === null) && T.titles.some((item) => item.election_id !== null));
});

test('text: candidate names are judged as Python judges them (twins that differ only in invisible characters)', () => {
  const T = V2.text;
  for (const item of T.candidates) {
    assert.equal(judgeConfig({ ...T.base, candidates: item.candidates }), item.election_id, item.why);
  }
  const twins = T.candidates.filter((item) => item.why.startsWith('twins'));
  assert.ok(twins.length >= 5 && twins.every((item) => item.election_id === null));
  assert.ok(T.candidates.filter((item) => item.why.startsWith('not twins')).every((item) => item.election_id !== null));
});

test('text: trustee names follow the same rules', () => {
  const T = V2.text;
  for (const item of T.trustee_names) {
    const trustees = [{ ...T.base.trustees[0], name: item.name }, ...T.base.trustees.slice(1)];
    assert.equal(judgeConfig({ ...T.base, trustees }), item.election_id, JSON.stringify(item.name));
  }
});

test('text: comparisonKey drops joiners and variation selectors and nothing else', () => {
  assert.equal(comparisonKey('Ali‍ce'), 'Alice');
  assert.equal(comparisonKey('A‌l︀i️ce'), 'Alice');
  assert.equal(comparisonKey('\u{1f468}‍\u{1f469}'), '\u{1f468}\u{1f469}');
  assert.equal(comparisonKey('é'), 'é');
  assert.equal(comparisonKey('a︐b'), 'a︐b');
  assert.equal(comparisonKey(''), '');
  for (const bad of [5, null, undefined, ['a']]) invalid(() => comparisonKey(bad));
});

// -- rings -----------------------------------------------------------------------------

const hexRings = (rings) => rings.map((ring) => ring.map((key) => key.toHex()));

test('rings: seeded ring order is the order Python computes', () => {
  const cases = V2.rings.seeded;
  assert.ok(cases.length >= 36);
  for (const item of cases) {
    const electionId = fromHex(item.election_id);
    const roll = item.roll.map((hex) => Point.fromHex(hex));
    const seed = fromHex(item.seed);
    assert.deepEqual(hexRings(assignRings(electionId, roll, item.ring_size, seed)), item.rings);
    assert.deepEqual(hexRings(assignRings(electionId, roll.toReversed(), item.ring_size, seed)), item.rings);
    const unseeded = hexRings(assignRings(electionId, roll, item.ring_size));
    assert.equal(JSON.stringify(unseeded) === JSON.stringify(item.rings), item.same_as_unseeded);
    assert.deepEqual(hexRings(assignRings(electionId, roll, item.ring_size, null)), unseeded);
    assert.deepEqual(hexRings(assignRings(electionId, roll, item.ring_size, undefined)), unseeded);
  }
  assert.ok(cases.some((item) => !item.same_as_unseeded));
});

test('rings: a seed is exactly 32 bytes or nothing', () => {
  const item = V2.rings.seeded[0];
  const electionId = fromHex(item.election_id);
  const roll = item.roll.map((hex) => Point.fromHex(hex));
  assert.equal(RING_SEED_BYTES, 32);
  for (const bad of [new Uint8Array(0), new Uint8Array(31), new Uint8Array(33), '00'.repeat(32), 0, 5n, false, {}, Array(32).fill(0)]) {
    invalid(() => assignRings(electionId, roll, item.ring_size, bad));
    invalid(() => checkRingSeed(bad));
  }
  assert.equal(checkRingSeed(null), null);
  assert.equal(checkRingSeed(undefined), null);
  assert.equal(checkRingSeed(new Uint8Array(32)).length, 32);
});

test('rings: a roll with a key and its negation is refused', () => {
  const electionId = fromHex(V2.rings.seeded[0].election_id);
  const cases = V2.rings.negations;
  assert.ok(cases.some((item) => item.refused) && cases.some((item) => !item.refused));
  for (const item of cases) {
    const roll = item.roll.map((hex) => Point.fromHex(hex));
    for (const seed of [null, new Uint8Array(32)]) {
      if (item.refused) {
        assert.throws(
          () => assignRings(electionId, roll, 2, seed),
          (error) => error instanceof ValidationError && /negation/.test(error.message),
          item.why,
        );
      } else {
        assert.ok(assignRings(electionId, roll, 2, seed).length >= 1, item.why);
      }
    }
  }
});

test('rings: rollKeyId is the x coordinate, equal for a key and its negation only', () => {
  for (const item of V2.rings.key_ids) {
    const key = Point.fromHex(item.key);
    assert.equal(toHex(rollKeyId(key)), item.id);
    assert.equal(toHex(rollKeyId(Point.fromHex(item.negation))), item.id);
    assert.equal(toHex(rollKeyId(key.neg())), item.id);
    assert.equal(item.negation, key.neg().toHex());
  }
  assert.equal(new Set(V2.rings.key_ids.map((item) => item.id)).size, V2.rings.key_ids.length);
  for (const bad of [null, 5n, '02' + '00'.repeat(32), G.sub(G), {}]) invalid(() => rollKeyId(bad));
});

// -- look-alikes of crypto values -------------------------------------------------------

/** An object with the prototype and the visible properties of `value`, made without its constructor. */
function lookAlike(value) {
  const copy = Object.create(Object.getPrototypeOf(value));
  for (const name of Object.getOwnPropertyNames(value)) {
    Object.defineProperty(copy, name, Object.getOwnPropertyDescriptor(value, name));
  }
  return Object.freeze(copy);
}

test('look-alikes: a value that is only instanceof a crypto class is not that class', () => {
  const ct = elgamal.encrypt(G, 1n)[0];
  const fake = lookAlike(ct);
  assert.ok(fake instanceof Ciphertext && fake.a.equals(ct.a) && fake.b.equals(ct.b));
  assert.equal(Ciphertext.isCiphertext(fake), false);
  assert.equal(SigmaProof.isSigmaProof(lookAlike(new SigmaProof(1n, 2n))), false);
  assert.equal(RingSignature.isRingSignature(lookAlike(new RingSignature(G, 1n, [1n, 2n]))), false);
});

test('look-alikes: a pairwise ballot with a look-alike ciphertext, proof or signature does not verify or encode', () => {
  const fixture = FIXTURES.get('pairwise3');
  const ballot = castPairwiseBallot(fixture.config, fixture.electionKey, fixture.rings, fixture.secrets[0], [1, 2, 0]);
  const ring = fixture.rings[ballot.ringIndex];
  const check = (b) => verifyPairwiseBallot(fixture.config, fixture.electionKey, ring, b);
  assert.equal(check(ballot), true);
  const rebuilt = (changes) =>
    new PairwiseBallot(
      ballot.electionId,
      ballot.ringIndex,
      changes.ciphertexts ?? ballot.ciphertexts,
      changes.bitProofs ?? ballot.bitProofs,
      changes.tripleProofs ?? ballot.tripleProofs,
      changes.signature ?? ballot.signature,
    );
  assert.equal(check(rebuilt({})), true); // rebuilding alone changes nothing
  const first = (items) => [lookAlike(items[0]), ...items.slice(1)];
  assert.ok(lookAlike(ballot.bitProofs[0]) instanceof SetMembershipProof);
  for (const changes of [
    { ciphertexts: first(ballot.ciphertexts) },
    { bitProofs: first(ballot.bitProofs) },
    { tripleProofs: first(ballot.tripleProofs) },
    { signature: lookAlike(ballot.signature) },
  ]) {
    const forged = rebuilt(changes);
    assert.equal(check(forged), false, Object.keys(changes)[0]);
    invalid(() => forged.toObj());
  }
});

test('look-alikes: a ranked ballot with a look-alike signature, and a roll entry with a look-alike proof, are refused', async () => {
  const fixture = FIXTURES.get('ranked4');
  const ballot = await castRankedBallot(fixture.config, fixture.electionKey, fixture.rings, fixture.secrets[0], [2, 0, 3, 1]);
  const ring = fixture.rings[ballot.ringIndex];
  assert.equal(verifyRankedBallot(fixture.config, fixture.electionKey, ring, ballot), true);
  const forged = new RankedBallot(ballot.electionId, ballot.ringIndex, ballot.box, lookAlike(ballot.signature));
  assert.equal(verifyRankedBallot(fixture.config, fixture.electionKey, ring, forged), false);
  invalid(() => forged.toObj());
  const boxed = new RankedBallot(ballot.electionId, ballot.ringIndex, lookAlike(ballot.box), ballot.signature);
  assert.equal(verifyRankedBallot(fixture.config, fixture.electionKey, ring, boxed), false);
  invalid(() => boxed.toObj());

  const secret = fixture.secrets[0];
  const proof = provePossession(secret, fixture.electionId);
  const entry = new RollEntry(baseMul(secret), proof);
  assert.ok(entry.toObj());
  const fake = new RollEntry(baseMul(secret), lookAlike(proof));
  assert.throws(() => fake.toObj(), (error) => error instanceof ValidationError || error instanceof CryptoError);
});
