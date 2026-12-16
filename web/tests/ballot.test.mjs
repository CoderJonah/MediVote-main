// ballot.mjs (ranked ballots) against the Python node and against its own rules.
//
// The last test is also the JavaScript half of the two-way interop test: with
// MEDIVOTE_BALLOT_OUT set it writes ballots of both kinds cast here, with
// tampered copies and how this code judges each, for
// tests/interop/test_js_ballot_interop.py to judge with the Python code.

import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  RankedBallot,
  ballotCiphertextBytes,
  ballotContext,
  castRankedBallot,
  checkBallotRanking,
  decodeRanking,
  encodeRanking,
  rankingPlaintextBytes,
  validateRanking,
  verifyRankedBallot,
} from '../js/medivote/ballot.mjs';
import { canonicalBytes, fromHex, toHex } from '../js/medivote/codec.mjs';
import { ElectionConfig, ValidationError } from '../js/medivote/election.mjs';
import { CryptoError } from '../js/medivote/errors.mjs';
import { G, INFINITY, N, Point, baseMul, scalarFromHex, scalarToHex } from '../js/medivote/group.mjs';
import * as kem from '../js/medivote/kem.mjs';
import { PairwiseBallot, castPairwiseBallot, verifyPairwiseBallot } from '../js/medivote/pairwise.mjs';
import { RingSignature, keyImage } from '../js/medivote/ring.mjs';
import { RollEntry, assignRings, provePossession, ringOf } from '../js/medivote/roll.mjs';
import { SigmaProof } from '../js/medivote/sigma.mjs';
import { ballotTx } from '../js/medivote/tx.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const vectorsFile =
  process.env.MEDIVOTE_BALLOT_VECTORS || join(here, '..', '..', 'tests', 'vectors', 'ballot_v1.json');
const DOCUMENT = JSON.parse(readFileSync(vectorsFile, 'utf8'));
const D = DOCUMENT.deterministic;

const invalid = (fn) => assert.throws(fn, (error) => error instanceof ValidationError);
const rejectsInvalid = (promise) => assert.rejects(promise, (error) => error instanceof ValidationError);

function loadFixture(raw) {
  const config = ElectionConfig.fromObj(raw.config);
  const roll = raw.roll.map((hex) => Point.fromHex(hex));
  return {
    name: raw.name,
    config,
    pairwise: config.ballotMode === 'pairwise',
    electionId: config.electionId,
    electionSecret: scalarFromHex(raw.election_secret),
    electionKey: Point.fromHex(raw.election_key),
    secrets: raw.voter_secrets.map((hex) => scalarFromHex(hex)),
    outsider: scalarFromHex(raw.outsider_secret),
    roll,
    rings: assignRings(config.electionId, roll, config.ringSize),
  };
}

const FIXTURES = new Map(D.elections.fixtures.map((raw) => [raw.name, loadFixture(raw)]));
const R4 = FIXTURES.get('ranked4');
const R5 = FIXTURES.get('ranked5_truncation');
const P4 = FIXTURES.get('pairwise4');
const P3 = FIXTURES.get('pairwise3');

/** "valid", "undecodable" or "invalid": the procedure of tools/gen_ballot_vectors.py `judge`. */
function judge(fixture, obj) {
  let ballot;
  try {
    ballot = fixture.pairwise ? PairwiseBallot.fromObj(obj, fixture.config) : RankedBallot.fromObj(obj, fixture.config);
  } catch (error) {
    if (error instanceof ValidationError) return 'undecodable';
    throw error; // decoding may only ever throw ValidationError
  }
  if (ballot.ringIndex >= fixture.rings.length) return 'invalid';
  const ring = fixture.rings[ballot.ringIndex];
  const verify = fixture.pairwise ? verifyPairwiseBallot : verifyRankedBallot;
  return verify(fixture.config, fixture.electionKey, ring, ballot) ? 'valid' : 'invalid';
}

/** The ranking inside a ranked ballot, read with the election's secret key (null: spoiled). */
async function open(fixture, ballot) {
  const context = ballotContext(fixture.electionId, ballot.keyImage);
  return decodeRanking(await kem.openBox(fixture.electionSecret, ballot.box, context), fixture.config);
}

const clone = (obj) => JSON.parse(JSON.stringify(obj));
const bump = (hex) => scalarToHex((scalarFromHex(hex, true) % (N - 1n)) + 1n);
const otherPoint = (hex) => Point.fromHex(hex).add(G).toHex();
const flip = (hex) => (hex[0] === '0' ? '1' : '0') + hex.slice(1);

const COMMON_TAMPERS = [
  ['another ring index', (o) => { o.ring_index = o.ring_index === 0 ? 1 : 0; }],
  ['a ring index the election does not have', (o) => { o.ring_index = 99; }],
  ['a ring index that is a string', (o) => { o.ring_index = String(o.ring_index); }],
  ['another election id', (o) => { o.election_id = flip(o.election_id); }],
  ['signature challenge changed', (o) => { o.signature.c0 = bump(o.signature.c0); }],
  ['a signature response changed', (o) => { o.signature.s[1] = bump(o.signature.s[1]); }],
  ['signature responses rotated', (o) => { o.signature.s.push(o.signature.s.shift()); }],
  ['another key image', (o) => { o.signature.key_image = otherPoint(o.signature.key_image); }],
  ['a response dropped', (o) => { o.signature.s.pop(); }],
  ['a key missing', (o) => { delete o.ring_index; }],
  ['an unknown key', (o) => { o.note = 'hello'; }],
];
const RANKED_TAMPERS = [
  ['ciphertext bit flipped', (o) => { o.box.ct = flip(o.box.ct); }],
  ['ciphertext last byte changed', (o) => { o.box.ct = o.box.ct.slice(0, -1) + (o.box.ct.endsWith('0') ? '1' : '0'); }],
  ['ciphertext of another size', (o) => { o.box.ct += '00'; }],
  ['another ephemeral point', (o) => { o.box.ephemeral = otherPoint(o.box.ephemeral); }],
  ['box proof response changed', (o) => { o.box.proof.s = bump(o.box.proof.s); }],
  ['box proof challenge changed', (o) => { o.box.proof.c = bump(o.box.proof.c); }],
];
const PAIRWISE_TAMPERS = [
  ['two ciphertexts swapped', (o) => { o.ciphertexts.reverse(); }],
  ['a ciphertext shifted by one', (o) => { o.ciphertexts[1].b = otherPoint(o.ciphertexts[1].b); }],
  ['a bit proof response changed', (o) => { o.bit_proofs[1].s[1] = bump(o.bit_proofs[1].s[1]); }],
  ['a bit proof challenge changed', (o) => { o.bit_proofs[0].c[0] = bump(o.bit_proofs[0].c[0]); }],
  ['a triple proof response changed', (o) => { o.triple_proofs[0].s[0] = bump(o.triple_proofs[0].s[0]); }],
  ['a triple proof dropped', (o) => { o.triple_proofs.pop(); }],
  ['bit proofs and triple proofs exchanged', (o) => { [o.bit_proofs, o.triple_proofs] = [o.triple_proofs, o.bit_proofs]; }],
];

function tamperedCopies(fixture, obj) {
  const tampers = [...COMMON_TAMPERS, ...(fixture.pairwise ? PAIRWISE_TAMPERS : RANKED_TAMPERS)];
  return tampers.map(([why, tamper]) => {
    const copy = clone(obj);
    tamper(copy);
    return { why, ballot: copy, verdict: judge(fixture, copy) };
  });
}

// -- rankings as bytes -------------------------------------------------------------------

test('ballot: rankings are encoded exactly as Python encodes them', () => {
  for (const item of D.rankings.encodings) {
    const encoded = encodeRanking(item.ranking, item.n);
    assert.equal(toHex(encoded), item.encoded);
    assert.equal(encoded.length, rankingPlaintextBytes(item.n));
    assert.equal(ballotCiphertextBytes(item.n), item.n + 2 + 16);
  }
  for (const item of D.rankings.invalid) {
    invalid(() => encodeRanking(item.ranking, item.n));
    invalid(() => validateRanking(item.ranking, item.n));
  }
  for (const bad of [[1.5], [1n], [null], [undefined], [, 1], [Number.NaN], [[0]], new Set([0, 1]), Uint8Array.of(0, 1), null]) {
    invalid(() => validateRanking(bad, 4));
  }
  for (const n of [1.5, '4', null, 4n, true]) invalid(() => validateRanking([0], n));
  const source = [1, 0];
  const validated = validateRanking(source, 4);
  assert.notEqual(validated, source);
  assert.deepEqual(validated, [1, 0]);
});

test('ballot: contexts and key images agree with Python', () => {
  for (const item of D.rankings.contexts) {
    const electionId = fromHex(item.election_id);
    const image = keyImage(scalarFromHex(item.secret), electionId);
    assert.equal(image.toHex(), item.key_image);
    assert.equal(toHex(ballotContext(electionId, image)), item.context);
    assert.notEqual(toHex(ballotContext(electionId, image.add(G))), item.context);
  }
  invalid(() => ballotContext(R4.electionId, INFINITY));
  invalid(() => ballotContext(R4.electionId.subarray(1), G));
  invalid(() => ballotContext(toHex(R4.electionId), G));
});

test('ballot: decodeRanking accepts exactly the encodings of acceptable rankings', () => {
  assert.deepEqual(decodeRanking(encodeRanking([2, 0, 3, 1], 4), R4.config), [2, 0, 3, 1]);
  assert.equal(decodeRanking(encodeRanking([2, 0], 4), R4.config), null); // truncation not allowed
  assert.deepEqual(decodeRanking(encodeRanking([4, 2], 5), R5.config), [4, 2]);
  assert.deepEqual(decodeRanking(encodeRanking([], 5), R5.config), []);
  const good = encodeRanking([4, 2], 5);
  const spoil = (change) => {
    const data = Uint8Array.from(good);
    change(data);
    return decodeRanking(data, R5.config);
  };
  assert.equal(spoil((d) => { d[3] = 4; }), null); // the same candidate twice
  assert.equal(spoil((d) => { d[3] = 5; }), null); // a candidate that does not exist
  assert.equal(spoil((d) => { d[6] = 1; }), null); // padding that is not zero
  assert.equal(spoil((d) => { d[1] = 6; }), null); // a length beyond the data
  assert.equal(decodeRanking(good.subarray(1), R5.config), null);
  assert.equal(decodeRanking(toHex(good), R5.config), null);
  invalid(() => decodeRanking(good, { nCandidates: 5 }));
});

// -- ballots made in Python ------------------------------------------------------------------

const RANKED_CASES = DOCUMENT.ballots.cases.filter((item) => !FIXTURES.get(item.election).pairwise);

test('ballot: ranked ballots cast in Python verify here and open to their rankings', async () => {
  assert.ok(RANKED_CASES.length >= 5);
  assert.ok(RANKED_CASES.some((item) => item.ranking.length === 0));
  assert.ok(RANKED_CASES.some((item) => item.ranking.length > 0 && item.ranking.length < 5));
  for (const item of RANKED_CASES) {
    const fixture = FIXTURES.get(item.election);
    assert.equal(judge(fixture, item.ballot), 'valid', `${item.election} voter ${item.voter}`);
    const ballot = RankedBallot.fromObj(item.ballot, fixture.config);
    assert.deepEqual(ballot.toObj(), item.ballot);
    assert.equal(ballot.keyImage.toHex(), item.key_image);
    assert.equal(keyImage(fixture.secrets[item.voter], fixture.electionId).toHex(), item.key_image);
    assert.equal(ballot.ringIndex, ringOf(fixture.rings, fixture.roll[item.voter]));
    assert.deepEqual(await open(fixture, ballot), item.ranking);
    // The ring it names is the only ring it verifies in.
    fixture.rings.forEach((ring, index) => {
      const ok = verifyRankedBallot(fixture.config, fixture.electionKey, ring, ballot);
      assert.equal(ok, index === ballot.ringIndex);
    });
  }
});

test('ballot: tampered ranked ballots from Python are refused here, at the same stage', () => {
  const tampered = RANKED_CASES.flatMap((item) => item.tampered.map((bad) => [item, bad]));
  assert.ok(tampered.length >= 30);
  assert.ok(tampered.some(([, bad]) => bad.why.includes('lifted')));
  for (const [item, bad] of tampered) {
    assert.notEqual(bad.verdict, 'valid');
    assert.equal(judge(FIXTURES.get(item.election), bad.ballot), bad.verdict, bad.why);
  }
});

// -- ballots made here ---------------------------------------------------------------------

test('ballot: a ballot cast here verifies, opens to its ranking and survives encoding', async () => {
  for (const [fixture, voter, ranking] of [
    [R4, 2, [3, 1, 0, 2]],
    [R5, 0, [0, 1, 2, 3, 4]],
    [R5, 4, [2, 4]],
    [R5, 6, []],
  ]) {
    const ballot = await castRankedBallot(fixture.config, fixture.electionKey, fixture.rings, fixture.secrets[voter], ranking);
    const ring = fixture.rings[ballot.ringIndex];
    assert.equal(verifyRankedBallot(fixture.config, fixture.electionKey, ring, ballot), true);
    assert.equal(ballot.ringIndex, ringOf(fixture.rings, fixture.roll[voter]));
    assert.equal(ballot.keyImage.toHex(), keyImage(fixture.secrets[voter], fixture.electionId).toHex());
    assert.deepEqual(await open(fixture, ballot), ranking);
    // Every ballot of an election has the same ciphertext length.
    assert.equal(ballot.box.ciphertext.length, ballotCiphertextBytes(fixture.config.nCandidates));
    const obj = JSON.parse(new TextDecoder().decode(canonicalBytes(ballot.toObj())));
    assert.equal(judge(fixture, obj), 'valid');
    assert.deepEqual(RankedBallot.fromObj(obj, fixture.config).toObj(), ballot.toObj());
    // Nothing in the ballot is the secret key or the public key.
    const text = JSON.stringify(obj);
    assert.ok(!text.includes(scalarToHex(fixture.secrets[voter])));
    assert.ok(!text.includes(fixture.roll[voter].toHex()));
  }
});

test('ballot: two ballots of one voter share a key image and nothing else', async () => {
  const cast = () => castRankedBallot(R4.config, R4.electionKey, R4.rings, R4.secrets[1], [0, 1, 2, 3]);
  const [first, second] = [await cast(), await cast()];
  assert.equal(first.keyImage.toHex(), second.keyImage.toHex());
  assert.notEqual(toHex(first.box.ciphertext), toHex(second.box.ciphertext));
  assert.notEqual(first.box.ephemeral.toHex(), second.box.ephemeral.toHex());
  assert.notEqual(first.signature.c0, second.signature.c0);
  const other = await castRankedBallot(R4.config, R4.electionKey, R4.rings, R4.secrets[2], [0, 1, 2, 3]);
  assert.notEqual(other.keyImage.toHex(), first.keyImage.toHex());
  // The same key in another election has another key image.
  assert.notEqual(keyImage(R4.secrets[1], R5.electionId).toHex(), first.keyImage.toHex());
});

test('ballot: casting refuses what the election does not allow', async () => {
  const cast = (changes = {}) => {
    const a = { fixture: R4, key: R4.electionKey, rings: R4.rings, secret: R4.secrets[0], ranking: [0, 1, 2, 3], ...changes };
    return castRankedBallot(a.config ?? a.fixture.config, a.key, a.rings, a.secret, a.ranking);
  };
  await cast(); // the baseline is fine
  await rejectsInvalid(cast({ ranking: [0, 1, 2] })); // incomplete, truncation not allowed
  await rejectsInvalid(cast({ ranking: [] }));
  await rejectsInvalid(cast({ ranking: [0, 1, 2, 2] }));
  await rejectsInvalid(cast({ ranking: [0, 1, 2, 4] }));
  await rejectsInvalid(cast({ ranking: '0123' }));
  await rejectsInvalid(cast({ secret: R4.outsider })); // not on the roll
  await rejectsInvalid(cast({ key: INFINITY }));
  await rejectsInvalid(cast({ key: R4.electionKey.toHex() }));
  await rejectsInvalid(cast({ config: P4.config })); // a pairwise election
  await rejectsInvalid(cast({ config: R4.config.toObj() })); // not an ElectionConfig
  await rejectsInvalid(cast({ rings: [] }));
  await rejectsInvalid(cast({ rings: [R4.roll] })); // one ring of seven: larger than this election allows
  await rejectsInvalid(cast({ rings: R4.rings.map((ring) => ring.map((key) => key.toHex())) }));
  for (const secret of [0n, N, 5, '5', null]) {
    await assert.rejects(cast({ secret }), (error) => error instanceof CryptoError && !(error instanceof ValidationError));
  }
  invalid(() => checkBallotRanking(R4.config, [0]));
  assert.deepEqual(checkBallotRanking(R5.config, [0]), [0]);
});

test('ballot: every tampered copy of a ballot cast here is refused', async () => {
  const ballot = await castRankedBallot(R5.config, R5.electionKey, R5.rings, R5.secrets[3], [1, 3, 0]);
  const copies = tamperedCopies(R5, ballot.toObj());
  assert.equal(copies.length, COMMON_TAMPERS.length + RANKED_TAMPERS.length);
  for (const copy of copies) assert.notEqual(copy.verdict, 'valid', copy.why);
  assert.ok(copies.some((copy) => copy.verdict === 'undecodable'));
  assert.ok(copies.some((copy) => copy.verdict === 'invalid'));
  // Values canonical JSON cannot carry (so they are not in the interop file) are refused too.
  for (const ringIndex of [0.5, -0, 2 ** 53, null, true, 1n, undefined]) {
    const verdict = judge(R5, { ...ballot.toObj(), ring_index: ringIndex });
    assert.equal(verdict, Object.is(ringIndex, -0) ? judge(R5, { ...ballot.toObj(), ring_index: 0 }) : 'undecodable');
  }
});

test('ballot: verification is bound to the election, its key and the ring, and never throws', async () => {
  const ballot = await castRankedBallot(R4.config, R4.electionKey, R4.rings, R4.secrets[0], [0, 1, 2, 3]);
  const ring = R4.rings[ballot.ringIndex];
  const verify = (changes = {}) => {
    const a = { config: R4.config, key: R4.electionKey, ring, ballot, ...changes };
    return verifyRankedBallot(a.config, a.key, a.ring, a.ballot);
  };
  assert.equal(verify(), true);
  assert.equal(verify({ key: R4.electionKey.add(G) }), false);
  assert.equal(verify({ key: INFINITY }), false);
  assert.equal(verify({ key: null }), false);
  assert.equal(verify({ ring: R4.rings[1 - ballot.ringIndex] }), false);
  assert.equal(verify({ ring: [...ring].reverse() }), false);
  assert.equal(verify({ ring: ring.slice(1) }), false);
  assert.equal(verify({ ring: [...ring, G.mul(77n)] }), false);
  assert.equal(verify({ ring: null }), false);
  assert.equal(verify({ ring: R4.roll }), false);
  assert.equal(verify({ config: R5.config }), false);
  assert.equal(verify({ config: P4.config }), false);
  assert.equal(verify({ config: null }), false);
  assert.equal(verify({ config: R4.config.toObj() }), false);
  assert.equal(verify({ config: new ElectionConfig({}) }), false);
  assert.equal(verify({ ballot: ballot.toObj() }), false);
  assert.equal(verify({ ballot: null }), false);
  // The same definition with another nonce is another election.
  const twinObj = R4.config.toObj();
  twinObj.nonce = '11'.repeat(16);
  assert.equal(verify({ config: ElectionConfig.fromObj(twinObj) }), false);

  const { electionId, ringIndex, box, signature } = ballot;
  const built = (...args) => verify({ ballot: new RankedBallot(...args) });
  assert.equal(built(electionId, ringIndex, box, signature), true);
  assert.equal(built(R5.electionId, ringIndex, box, signature), false);
  assert.equal(built(toHex(electionId), ringIndex, box, signature), false);
  assert.equal(built(electionId, ringIndex + 1, box, signature), false);
  assert.equal(built(electionId, -1, box, signature), false);
  assert.equal(built(electionId, 2 ** 40, box, signature), false);
  assert.equal(built(electionId, String(ringIndex), box, signature), false);
  assert.equal(built(electionId, ringIndex, null, signature), false);
  assert.equal(built(electionId, ringIndex, box.toObj(), signature), false);
  assert.equal(built(electionId, ringIndex, box, null), false);
  assert.equal(built(electionId, ringIndex, box, signature.toObj()), false);
  const ct = box.ciphertext;
  assert.equal(built(electionId, ringIndex, new kem.SealedBox(box.ephemeral, ct.subarray(1), box.proof), signature), false);
  assert.equal(built(electionId, ringIndex, new kem.SealedBox(INFINITY, ct, box.proof), signature), false);
  assert.equal(built(electionId, ringIndex, new kem.SealedBox(box.ephemeral, ct, new SigmaProof(0n, 0n)), signature), false);
  assert.equal(built(electionId, ringIndex, new kem.SealedBox(box.ephemeral, ct, { c: 1n, s: 1n }), signature), false);
  const { keyImage: image, c0, responses } = signature;
  assert.equal(built(electionId, ringIndex, box, new RingSignature(INFINITY, c0, responses)), false);
  assert.equal(built(electionId, ringIndex, box, new RingSignature(image, 0n, responses)), false);
  assert.equal(built(electionId, ringIndex, box, new RingSignature(image, c0, responses.slice(1))), false);
  assert.equal(built(electionId, ringIndex, box, new RingSignature(image, c0, [...responses.slice(1), N])), false);
  assert.equal(built(electionId, ringIndex, box, new RingSignature(image, c0, 'responses')), false);
  invalid(() => new RankedBallot(electionId, ringIndex, box, null).toObj());
  invalid(() => new RankedBallot(electionId, ringIndex, null, signature).toObj());
  invalid(() => new RankedBallot(electionId, 0.5, box, signature).toObj());
  invalid(() => RankedBallot.fromObj(ballot.toObj(), R5.config));
  invalid(() => RankedBallot.fromObj(ballot.toObj(), P4.config));
  invalid(() => RankedBallot.fromObj([ballot.toObj()], R4.config));
});

test('ballot: a box lifted into another voter\'s properly signed ballot does not verify', async () => {
  // The copy attack, with the thief's own valid ring signature over the victim's box.
  const { hashObj } = await import('../js/medivote/codec.mjs');
  const { sign } = await import('../js/medivote/ring.mjs');
  const victim = await castRankedBallot(R4.config, R4.electionKey, R4.rings, R4.secrets[0], [3, 2, 1, 0]);
  const thief = R4.secrets[4];
  const ringIndex = ringOf(R4.rings, baseMul(thief));
  const digest = hashObj('medivote/ballot/ranked/digest', {
    box: victim.box.toObj(),
    election_id: toHex(R4.electionId),
    ring_index: ringIndex,
  });
  const signature = sign(digest, R4.rings[ringIndex], thief, R4.electionId);
  const lifted = new RankedBallot(R4.electionId, ringIndex, victim.box, signature);
  assert.equal(verifyRankedBallot(R4.config, R4.electionKey, R4.rings[ringIndex], lifted), false);
  // The same construction with the thief's own box is a valid ballot: only the box is wrong above.
  const own = await castRankedBallot(R4.config, R4.electionKey, R4.rings, thief, [3, 2, 1, 0]);
  assert.equal(verifyRankedBallot(R4.config, R4.electionKey, R4.rings[ringIndex], own), true);
});

// -- JavaScript to Python -------------------------------------------------------------------

test('interop: ballots of both kinds cast here, written for Python when MEDIVOTE_BALLOT_OUT is set', async () => {
  const plan = [
    [R4, 1, [1, 3, 0, 2], true],
    [R4, 6, [0, 1, 2, 3], false],
    [R5, 0, [3, 0, 4, 1, 2], false],
    [R5, 5, [2, 4], true],
    [R5, 7, [], false],
    [P4, 3, [3, 1, 2, 0], true],
    [P3, 0, [2, 0, 1], false],
    [P3, 3, [0, 1, 2], false],
    // the smallest ring, larger rings, more candidates
    [FIXTURES.get('ranked2_ring2'), 0, [0, 1], true],
    [FIXTURES.get('ranked2_ring2'), 4, [1, 0], false],
    [FIXTURES.get('ranked10_ring16'), 36, [3, 9, 0, 4, 1, 8, 2, 7, 5, 6], true],
    [FIXTURES.get('ranked10_ring16'), 17, [6], false],
    [FIXTURES.get('pairwise6_ring16'), 2, [5, 3, 0, 1, 4, 2], true],
  ];
  const cases = [];
  for (const [fixture, voter, ranking, withTampering] of plan) {
    const cast = fixture.pairwise ? castPairwiseBallot : castRankedBallot;
    const ballot = await cast(fixture.config, fixture.electionKey, fixture.rings, fixture.secrets[voter], ranking);
    const obj = ballot.toObj();
    assert.equal(judge(fixture, obj), 'valid');
    const tx = ballotTx(fixture.config.chainId, obj);
    const tampered = withTampering ? tamperedCopies(fixture, obj) : [];
    for (const copy of tampered) assert.notEqual(copy.verdict, 'valid', copy.why);
    cases.push({
      election: fixture.name,
      voter,
      ranking,
      ballot: obj,
      key_image: ballot.keyImage.toHex(),
      tx: { encoded: tx.toHex(), tx_id: toHex(tx.txId), content_id: toHex(tx.contentId) },
      tampered,
    });
  }
  const registrations = [R4, P3].map((fixture) => ({
    election: fixture.name,
    voter: 2,
    entry: new RollEntry(fixture.roll[2], provePossession(fixture.secrets[2], fixture.electionId)).toObj(),
  }));
  const document = {
    format: 'medivote-js-ballot-interop',
    version: 1,
    note: 'Test data.  Every secret here is derived from a public label and protects nothing.',
    registrations,
    cases,
  };
  const encoded = canonicalBytes(document);
  assert.ok(encoded.length > 10000);
  if (process.env.MEDIVOTE_BALLOT_OUT) writeFileSync(process.env.MEDIVOTE_BALLOT_OUT, encoded);
});
