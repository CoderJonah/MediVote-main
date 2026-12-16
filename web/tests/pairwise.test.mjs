// pairwise.mjs against the Python node and against its own rules.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { SetMembershipProof } from '../js/medivote/bitproof.mjs';
import { ElectionConfig, ValidationError } from '../js/medivote/election.mjs';
import { Ciphertext, decrypt } from '../js/medivote/elgamal.mjs';
import { CryptoError } from '../js/medivote/errors.mjs';
import { G, INFINITY, N, Point, scalarFromHex, scalarToHex } from '../js/medivote/group.mjs';
import {
  PairwiseBallot,
  castPairwiseBallot,
  pairs,
  rankingBits,
  triples,
  verifyPairwiseBallot,
} from '../js/medivote/pairwise.mjs';
import { RingSignature, keyImage } from '../js/medivote/ring.mjs';
import { assignRings, ringOf } from '../js/medivote/roll.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const vectorsFile =
  process.env.MEDIVOTE_BALLOT_VECTORS || join(here, '..', '..', 'tests', 'vectors', 'ballot_v1.json');
const DOCUMENT = JSON.parse(readFileSync(vectorsFile, 'utf8'));
const D = DOCUMENT.deterministic;

const invalid = (fn) => assert.throws(fn, (error) => error instanceof ValidationError);

function loadFixture(raw) {
  const config = ElectionConfig.fromObj(raw.config);
  const roll = raw.roll.map((hex) => Point.fromHex(hex));
  return {
    name: raw.name,
    config,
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
const P4 = FIXTURES.get('pairwise4');
const P3 = FIXTURES.get('pairwise3');
const R4 = FIXTURES.get('ranked4');

function judge(fixture, obj) {
  let ballot;
  try {
    ballot = PairwiseBallot.fromObj(obj, fixture.config);
  } catch (error) {
    if (error instanceof ValidationError) return 'undecodable';
    throw error; // decoding may only ever throw ValidationError
  }
  if (ballot.ringIndex >= fixture.rings.length) return 'invalid';
  const ring = fixture.rings[ballot.ringIndex];
  return verifyPairwiseBallot(fixture.config, fixture.electionKey, ring, ballot) ? 'valid' : 'invalid';
}

/** The bits inside a ballot, read with the election's secret key. */
const bitsOf = (fixture, ballot) => ballot.ciphertexts.map((ct) => Number(decrypt(fixture.electionSecret, ct, 1n)));

const cast = (fixture, voter, ranking) =>
  castPairwiseBallot(fixture.config, fixture.electionKey, fixture.rings, fixture.secrets[voter], ranking);

test('pairwise: pairs, triples and ranking bits agree with Python', () => {
  for (const shape of D.pairwise.shapes) {
    assert.deepEqual(pairs(shape.n), shape.pairs);
    assert.deepEqual(triples(shape.n), shape.triples);
    assert.equal(shape.pairs.length, (shape.n * (shape.n - 1)) / 2);
    assert.equal(shape.triples.length, (shape.n * (shape.n - 1) * (shape.n - 2)) / 6);
  }
  for (const item of D.pairwise.bits) assert.deepEqual(rankingBits(item.ranking, item.n), item.bits);
  for (const item of D.pairwise.incomplete) invalid(() => rankingBits(item.ranking, item.n));
  for (const item of D.rankings.invalid) invalid(() => rankingBits(item.ranking, item.n));
  for (const n of [1, 65, 2.5, '4', null, 4n]) {
    invalid(() => pairs(n));
    invalid(() => triples(n));
  }
  assert.equal(pairs(64).length, 2016);
  // The bits of a ranking determine it: all 24 rankings of four candidates give distinct bits.
  const seen = new Set();
  const permute = (rest, done = []) => {
    if (rest.length === 0) seen.add(rankingBits(done, 4).join(''));
    rest.forEach((item, index) => permute([...rest.slice(0, index), ...rest.slice(index + 1)], [...done, item]));
  };
  permute([0, 1, 2, 3]);
  assert.equal(seen.size, 24);
});

const PAIRWISE_CASES = DOCUMENT.ballots.cases.filter((item) => FIXTURES.get(item.election).config.ballotMode === 'pairwise');

test('pairwise: ballots cast in Python verify here and hold the bits of their rankings', () => {
  assert.ok(PAIRWISE_CASES.length >= 2);
  for (const item of PAIRWISE_CASES) {
    const fixture = FIXTURES.get(item.election);
    assert.equal(judge(fixture, item.ballot), 'valid', `${item.election} voter ${item.voter}`);
    const ballot = PairwiseBallot.fromObj(item.ballot, fixture.config);
    assert.deepEqual(ballot.toObj(), item.ballot);
    assert.equal(ballot.keyImage.toHex(), item.key_image);
    assert.equal(keyImage(fixture.secrets[item.voter], fixture.electionId).toHex(), item.key_image);
    assert.equal(ballot.ringIndex, ringOf(fixture.rings, fixture.roll[item.voter]));
    assert.deepEqual(bitsOf(fixture, ballot), rankingBits(item.ranking, fixture.config.nCandidates));
  }
});

test('pairwise: tampered ballots from Python are refused here, at the same stage', () => {
  const tampered = PAIRWISE_CASES.flatMap((item) => item.tampered.map((bad) => [item, bad]));
  assert.ok(tampered.length >= 20);
  for (const [item, bad] of tampered) {
    assert.notEqual(bad.verdict, 'valid');
    assert.equal(judge(FIXTURES.get(item.election), bad.ballot), bad.verdict, bad.why);
  }
});

test('pairwise: a ballot cast here verifies, holds the right bits and survives encoding', () => {
  for (const [fixture, voter, ranking] of [[P3, 1, [1, 0, 2]], [P4, 2, [3, 0, 2, 1]], [P4, 5, [0, 1, 2, 3]]]) {
    const ballot = cast(fixture, voter, ranking);
    const n = fixture.config.nCandidates;
    assert.equal(ballot.ciphertexts.length, pairs(n).length);
    assert.equal(ballot.bitProofs.length, pairs(n).length);
    assert.equal(ballot.tripleProofs.length, triples(n).length);
    assert.equal(verifyPairwiseBallot(fixture.config, fixture.electionKey, fixture.rings[ballot.ringIndex], ballot), true);
    assert.deepEqual(bitsOf(fixture, ballot), rankingBits(ranking, n));
    assert.equal(ballot.keyImage.toHex(), keyImage(fixture.secrets[voter], fixture.electionId).toHex());
    const obj = JSON.parse(JSON.stringify(ballot.toObj()));
    assert.equal(judge(fixture, obj), 'valid');
    assert.deepEqual(PairwiseBallot.fromObj(obj, fixture.config).toObj(), ballot.toObj());
    assert.ok(!JSON.stringify(obj).includes(scalarToHex(fixture.secrets[voter])));
    // Two rankings, two different sets of ciphertexts; one voter, one key image.
    const again = cast(fixture, voter, ranking);
    assert.equal(again.keyImage.toHex(), ballot.keyImage.toHex());
    assert.notEqual(again.ciphertexts[0].a.toHex(), ballot.ciphertexts[0].a.toHex());
  }
});

test('pairwise: casting refuses what the election does not allow', () => {
  for (const ranking of [[0, 1, 2], [], [0, 1, 2, 2], [0, 1, 2, 4], '0123', null]) invalid(() => cast(P4, 0, ranking));
  invalid(() => castPairwiseBallot(P4.config, P4.electionKey, P4.rings, P4.outsider, [0, 1, 2, 3]));
  invalid(() => castPairwiseBallot(P4.config, INFINITY, P4.rings, P4.secrets[0], [0, 1, 2, 3]));
  invalid(() => castPairwiseBallot(R4.config, R4.electionKey, R4.rings, R4.secrets[0], [0, 1, 2, 3]));
  invalid(() => castPairwiseBallot(P4.config.toObj(), P4.electionKey, P4.rings, P4.secrets[0], [0, 1, 2, 3]));
  invalid(() => castPairwiseBallot(P4.config, P4.electionKey, [P4.roll], P4.secrets[0], [0, 1, 2, 3]));
  for (const secret of [0n, N, 7, null]) {
    assert.throws(
      () => castPairwiseBallot(P4.config, P4.electionKey, P4.rings, secret, [0, 1, 2, 3]),
      (error) => error instanceof CryptoError && !(error instanceof ValidationError),
    );
  }
});

test('pairwise: every part of a ballot cast here is checked', () => {
  const ballot = cast(P4, 1, [2, 3, 0, 1]);
  const ring = P4.rings[ballot.ringIndex];
  const verify = (changes = {}) => {
    const a = { config: P4.config, key: P4.electionKey, ring, ballot, ...changes };
    return verifyPairwiseBallot(a.config, a.key, a.ring, a.ballot);
  };
  assert.equal(verify(), true);
  assert.equal(verify({ key: P4.electionKey.add(G) }), false);
  assert.equal(verify({ key: INFINITY }), false);
  assert.equal(verify({ ring: P4.rings[1 - ballot.ringIndex] }), false);
  assert.equal(verify({ ring: [...ring].reverse() }), false);
  assert.equal(verify({ ring: null }), false);
  assert.equal(verify({ config: P3.config }), false);
  assert.equal(verify({ config: R4.config }), false);
  assert.equal(verify({ config: null }), false);
  assert.equal(verify({ ballot: ballot.toObj() }), false);
  assert.equal(verify({ ballot: null }), false);

  const parts = [ballot.electionId, ballot.ringIndex, ballot.ciphertexts, ballot.bitProofs, ballot.tripleProofs, ballot.signature];
  const built = (index, value) => {
    const args = [...parts];
    args[index] = value;
    return verify({ ballot: new PairwiseBallot(...args) });
  };
  const replaced = (items, index, value) => items.map((item, i) => (i === index ? value : item));
  assert.equal(verify({ ballot: new PairwiseBallot(...parts) }), true);
  assert.equal(built(0, P3.electionId), false);
  assert.equal(built(0, null), false);
  assert.equal(built(1, ballot.ringIndex + 1), false);
  assert.equal(built(1, -1), false);
  const cts = ballot.ciphertexts;
  assert.equal(built(2, [cts[1], cts[0], ...cts.slice(2)]), false);
  assert.equal(built(2, cts.slice(1)), false);
  assert.equal(built(2, [...cts, cts[0]]), false);
  assert.equal(built(2, replaced(cts, 0, new Ciphertext(cts[0].a, cts[0].b.add(G)))), false);
  assert.equal(built(2, replaced(cts, 0, new Ciphertext(INFINITY, cts[0].b))), false);
  assert.equal(built(2, replaced(cts, 0, cts[0].toObj())), false);
  assert.equal(built(2, 'ciphertexts'), false);
  const bump = (proof, which, index) => {
    const lists = { challenges: [...proof.challenges], responses: [...proof.responses] };
    lists[which][index] = (lists[which][index] + 1n) % N;
    return new SetMembershipProof(lists.challenges, lists.responses);
  };
  // Each proof on its own: tamper with one and only that one, in every position.
  ballot.bitProofs.forEach((proof, index) => {
    assert.equal(built(3, replaced(ballot.bitProofs, index, bump(proof, 'responses', 0))), false, `bit proof ${index}`);
  });
  ballot.tripleProofs.forEach((proof, index) => {
    assert.equal(built(4, replaced(ballot.tripleProofs, index, bump(proof, 'challenges', 1))), false, `triple proof ${index}`);
  });
  assert.equal(built(3, ballot.bitProofs.slice(1)), false);
  assert.equal(built(4, []), false);
  assert.equal(built(4, [...ballot.tripleProofs].reverse()), false);
  assert.equal(built(3, replaced(ballot.bitProofs, 0, new SetMembershipProof([1n], [1n]))), false);
  assert.equal(built(3, replaced(ballot.bitProofs, 0, new SetMembershipProof([1n, N], [1n, 1n]))), false);
  assert.equal(built(3, replaced(ballot.bitProofs, 0, ballot.bitProofs[0].toObj())), false);
  const { keyImage: image, c0, responses } = ballot.signature;
  assert.equal(built(5, new RingSignature(image.add(G), c0, responses)), false);
  assert.equal(built(5, new RingSignature(INFINITY, c0, responses)), false);
  assert.equal(built(5, new RingSignature(image, (c0 % (N - 1n)) + 1n, responses)), false);
  assert.equal(built(5, new RingSignature(image, c0, responses.slice(1))), false);
  assert.equal(built(5, null), false);
  invalid(() => new PairwiseBallot(...replaced(parts, 5, null)).toObj());
  invalid(() => new PairwiseBallot(...replaced(parts, 2, [null])).toObj());
  invalid(() => PairwiseBallot.fromObj(ballot.toObj(), P3.config));
  invalid(() => PairwiseBallot.fromObj(ballot.toObj(), R4.config));
});

test('pairwise: proofs are bound to the voter: ciphertexts copied into another ballot do not verify', async () => {
  // The thief re-signs the victim's ciphertexts and proofs with their own key.
  const { hashObj } = await import('../js/medivote/codec.mjs');
  const { sign } = await import('../js/medivote/ring.mjs');
  const victim = cast(P4, 0, [1, 0, 3, 2]);
  const thief = P4.secrets[4];
  const ringIndex = ringOf(P4.rings, P4.roll[4]);
  const body = victim.toObj();
  delete body.signature;
  body.ring_index = ringIndex;
  const signature = sign(hashObj('medivote/pairwise/digest', body), P4.rings[ringIndex], thief, P4.electionId);
  const copied = new PairwiseBallot(P4.electionId, ringIndex, victim.ciphertexts, victim.bitProofs, victim.tripleProofs, signature);
  assert.equal(verifyPairwiseBallot(P4.config, P4.electionKey, P4.rings[ringIndex], copied), false);
  // With the victim's own signature and ring the same body is valid: the signature above is fine,
  // it is the proofs that do not fit the thief's key image.
  assert.equal(verifyPairwiseBallot(P4.config, P4.electionKey, P4.rings[victim.ringIndex], victim), true);
});

// -- a cheating voter ------------------------------------------------------------------------
//
// A roll member can always put a valid ring signature on whatever body they
// like, so the tests above (where the signature breaks as soon as the body
// changes) say nothing about the proofs.  Here every forged ballot is signed
// properly by its voter: it is rejected for the proofs alone.

async function resigned(fixture, voter, ciphertexts, bitProofs, tripleProofs) {
  const { hashObj, toHex } = await import('../js/medivote/codec.mjs');
  const { sign } = await import('../js/medivote/ring.mjs');
  const ringIndex = ringOf(fixture.rings, fixture.roll[voter]);
  const body = {
    bit_proofs: bitProofs.map((proof) => proof.toObj()),
    ciphertexts: ciphertexts.map((ct) => ct.toObj()),
    election_id: toHex(fixture.electionId),
    ring_index: ringIndex,
    triple_proofs: tripleProofs.map((proof) => proof.toObj()),
  };
  const signature = sign(hashObj('medivote/pairwise/digest', body), fixture.rings[ringIndex], fixture.secrets[voter], fixture.electionId);
  const ballot = new PairwiseBallot(fixture.electionId, ringIndex, ciphertexts, bitProofs, tripleProofs, signature);
  return verifyPairwiseBallot(fixture.config, fixture.electionKey, fixture.rings[ringIndex], ballot);
}

test('pairwise: a properly signed ballot with one bad proof or ciphertext is refused', async () => {
  const voter = 2;
  const ballot = cast(P4, voter, [1, 3, 2, 0]);
  const { ciphertexts: cts, bitProofs, tripleProofs } = ballot;
  const replaced = (items, index, value) => items.map((item, i) => (i === index ? value : item));
  const bump = (proof, which) => {
    const lists = { challenges: [...proof.challenges], responses: [...proof.responses] };
    lists[which][0] = (lists[which][0] + 1n) % N;
    return new SetMembershipProof(lists.challenges, lists.responses);
  };
  // The helper is sound: the untouched body, signed again, is a valid ballot.
  assert.equal(await resigned(P4, voter, cts, bitProofs, tripleProofs), true);
  for (let index = 0; index < bitProofs.length; index++) {
    for (const which of ['challenges', 'responses']) {
      const forged = replaced(bitProofs, index, bump(bitProofs[index], which));
      assert.equal(await resigned(P4, voter, cts, forged, tripleProofs), false, `bit proof ${index} ${which}`);
    }
  }
  for (let index = 0; index < tripleProofs.length; index++) {
    for (const which of ['challenges', 'responses']) {
      const forged = replaced(tripleProofs, index, bump(tripleProofs[index], which));
      assert.equal(await resigned(P4, voter, cts, bitProofs, forged), false, `triple proof ${index} ${which}`);
    }
  }
  // A proof moved to another position does not fit there (its context names its pair).
  assert.equal(await resigned(P4, voter, cts, [bitProofs[1], bitProofs[0], ...bitProofs.slice(2)], tripleProofs), false);
  assert.equal(await resigned(P4, voter, cts, bitProofs, [...tripleProofs].reverse()), false);
  // A ciphertext that holds one more than it did (2 or 1): the old proofs do not fit it.
  for (let index = 0; index < cts.length; index++) {
    const more = replaced(cts, index, new Ciphertext(cts[index].a, cts[index].b.add(G)));
    assert.equal(await resigned(P4, voter, more, bitProofs, tripleProofs), false, `ciphertext ${index}`);
  }
  // Another voter's proofs for the same ranking do not fit this voter's key image.
  const other = cast(P4, 3, [1, 3, 2, 0]);
  assert.equal(await resigned(P4, voter, other.ciphertexts, other.bitProofs, other.tripleProofs), false);
});

test('pairwise: bits that are bits but form a cycle are refused (the triple proofs)', async () => {
  const { taggedHash } = await import('../js/medivote/codec.mjs');
  const { encrypt } = await import('../js/medivote/elgamal.mjs');
  const { proveInSet } = await import('../js/medivote/bitproof.mjs');
  const voter = 1;
  const image = keyImage(P3.secrets[voter], P3.electionId);
  const bitContext = (i, j) => taggedHash('medivote/pairwise/bit', P3.electionId, image.toBytes(), Uint8Array.of(i, j));
  // Honest encryptions and honest bit proofs of the given bits, in pairs(3) order: (0,1) (0,2) (1,2).
  const make = (bits) => {
    const encrypted = bits.map((bit) => encrypt(P3.electionKey, BigInt(bit)));
    const cts = encrypted.map(([ct]) => ct);
    const proofs = pairs(3).map(([i, j], index) =>
      proveInSet(P3.electionKey, cts[index], BigInt(bits[index]), encrypted[index][1], [0n, 1n], bitContext(i, j)),
    );
    return [cts, proofs, encrypted.map(([, r]) => r)];
  };
  const honest = cast(P3, voter, [0, 1, 2]);
  // Control: hand-made bits of a real ranking, with an honestly made triple proof, verify.
  const [goodCts, goodProofs, goodR] = make([1, 1, 1]);
  const tripleContext = taggedHash('medivote/pairwise/triple', P3.electionId, image.toBytes(), Uint8Array.of(0, 1, 2));
  const goodTriple = proveInSet(
    P3.electionKey,
    goodCts[0].add(goodCts[2]).sub(goodCts[1]),
    1n,
    goodR[0] + goodR[2] - goodR[1],
    [0n, 1n],
    tripleContext,
  );
  assert.equal(await resigned(P3, voter, goodCts, goodProofs, [goodTriple]), true);
  // The two cycles: 0 over 1, 1 over 2, 2 over 0 (sum 2) and the reverse (sum -1).
  for (const cyclic of [[1, 0, 1], [0, 1, 0]]) {
    const [cts, proofs, r] = make(cyclic);
    const combined = cts[0].add(cts[2]).sub(cts[1]);
    const value = BigInt(cyclic[0] + cyclic[2] - cyclic[1]);
    assert.ok(value === 2n || value === -1n);
    // No honest proof exists for the combination...
    assert.throws(
      () => proveInSet(P3.electionKey, combined, value, r[0] + r[2] - r[1], [0n, 1n], tripleContext),
      (error) => error instanceof CryptoError,
    );
    // ...and proofs that are valid for other statements do not help.
    for (const triple of [goodTriple, honest.tripleProofs[0], proofs[0]]) {
      assert.equal(await resigned(P3, voter, cts, proofs, [triple]), false, cyclic.join(''));
    }
  }
});
