// election.mjs against the Python node (tests/vectors/ballot_v1.json) and against its own rules.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { canonicalBytes, fromHex, toHex } from '../js/medivote/codec.mjs';
import {
  BALLOT_MODES,
  ElectionConfig,
  RULES,
  TrusteeInfo,
  ValidationError,
  checkElectionId,
  isChainId,
  isCleanText,
  isWeakPublicKey,
  ruleNeedsRankings,
} from '../js/medivote/election.mjs';
import { MediVoteError } from '../js/medivote/errors.mjs';
import { INFINITY } from '../js/medivote/group.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const vectorsFile =
  process.env.MEDIVOTE_BALLOT_VECTORS || join(here, '..', '..', 'tests', 'vectors', 'ballot_v1.json');
const V = JSON.parse(readFileSync(vectorsFile, 'utf8')).deterministic.elections;

const invalid = (fn) => assert.throws(fn, (error) => error instanceof ValidationError);
const base = () => structuredClone(V.fixtures[0].config);

/** A config built field by field, for tests of `validate` that `fromObj` cannot reach. */
function build(changes = {}) {
  const decoded = ElectionConfig.fromObj(base());
  const fields = {};
  for (const key of Object.keys(decoded)) fields[key] = decoded[key];
  return new ElectionConfig({ ...fields, ...changes });
}

test('election: definitions made in Python decode, re-encode and give the same id', () => {
  const cases = [...V.fixtures, ...V.valid];
  assert.ok(cases.length >= 10);
  for (const item of cases) {
    const config = ElectionConfig.fromObj(item.config);
    assert.equal(toHex(config.electionId), item.election_id, item.why ?? item.name);
    assert.deepEqual(config.toObj(), item.config);
    assert.deepEqual(canonicalBytes(config.toObj()), canonicalBytes(item.config));
    assert.equal(config.nCandidates, item.config.candidates.length);
  }
  assert.equal(new Set(cases.map((item) => item.election_id)).size, cases.length);
});

test('election: every definition Python refuses is refused here', () => {
  assert.ok(V.invalid.length >= 40);
  for (const item of V.invalid) {
    assert.throws(
      () => ElectionConfig.fromObj(item.config),
      (error) => error instanceof ValidationError,
      `accepted: ${item.why}`,
    );
  }
});

test('election: changing any field changes the id', () => {
  const original = V.fixtures[0].election_id;
  const changes = {
    allow_truncation: true,
    candidates: ['Ada', 'Grace', 'Linus', 'Kent'],
    chain_id: 'vectors-chain2',
    closes_at_ms: 2001,
    nonce: '00'.repeat(15) + '01',
    opens_at_ms: 999,
    registrar: V.strong_keys[2],
    ring_size: 4,
    tally_rule: 'irv',
    title: 'Ballot vectors.',
  };
  for (const [key, value] of Object.entries(changes)) {
    const obj = base();
    obj[key] = value;
    assert.notEqual(toHex(ElectionConfig.fromObj(obj).electionId), original, key);
  }
  const reordered = base();
  reordered.candidates.reverse();
  assert.notEqual(toHex(ElectionConfig.fromObj(reordered).electionId), original);
  const renamed = base();
  renamed.trustees[0].name = 'trustee-2';
  assert.notEqual(toHex(ElectionConfig.fromObj(renamed).electionId), original);
  // A pairwise election with otherwise the same fields is another election.
  const pairwise = base();
  pairwise.ballot_mode = 'pairwise';
  pairwise.tally_rule = 'schulze';
  assert.notEqual(toHex(ElectionConfig.fromObj(pairwise).electionId), original);
});

test('election: small-order Ed25519 keys are recognised, exactly the ones Python lists', () => {
  assert.ok(V.weak_keys.length >= 10);
  for (const key of V.weak_keys) assert.equal(isWeakPublicKey(fromHex(key)), true, key);
  for (const key of V.strong_keys) assert.equal(isWeakPublicKey(fromHex(key)), false, key);
  assert.equal(isWeakPublicKey(new Uint8Array(31)), false); // not a key at all
  assert.equal(isWeakPublicKey('00'.repeat(32)), false);
  for (const key of V.weak_keys) {
    const obj = base();
    obj.registrar = key;
    invalid(() => ElectionConfig.fromObj(obj));
    const trustee = base();
    trustee.trustees[0].sign_key = key;
    invalid(() => ElectionConfig.fromObj(trustee));
  }
});

test('election: decoding is strict about shapes and types', () => {
  for (const value of [null, undefined, 5, 'x', [], [base()], new Map(), JSON.stringify(base())]) {
    invalid(() => ElectionConfig.fromObj(value));
  }
  class Sneaky {}
  invalid(() => ElectionConfig.fromObj(Object.assign(new Sneaky(), base())));
  for (const key of Object.keys(base())) {
    const obj = base();
    delete obj[key];
    invalid(() => ElectionConfig.fromObj(obj));
  }
  for (const [key, value] of [
    ['candidates', { 0: 'Ada', 1: 'Grace', length: 2 }],
    ['trustees', { 0: base().trustees[0], length: 1 }],
    ['trustees', [null]],
    ['trustees', ['trustee']],
    ['threshold', 1.5],
    ['threshold', '1'],
    ['threshold', 1n],
    ['ring_size', 3.5],
    ['ring_size', null],
    ['opens_at_ms', 2 ** 53],
    ['closes_at_ms', Number.POSITIVE_INFINITY],
    ['closes_at_ms', Number.NaN],
    ['allow_truncation', 'false'],
    ['allow_truncation', 0],
    ['allow_truncation', null],
    ['ballot_mode', ['encrypted_ranking']],
    ['tally_rule', 'toString'],
    ['ballot_mode', 'constructor'],
    ['nonce', null],
    ['nonce', '0'.repeat(31) + 'g'],
    ['registrar', 5],
    ['chain_id', ['vectors-chain']],
    ['chain_id', ''],
    ['chain_id', '-chain'],
    ['chain_id', 'a'.repeat(33)],
  ]) {
    const obj = base();
    obj[key] = value;
    assert.throws(() => ElectionConfig.fromObj(obj), (error) => error instanceof ValidationError, `${key}=${String(value)}`);
  }
  const trusteeMissing = base();
  delete trusteeMissing.trustees[0].name;
  invalid(() => ElectionConfig.fromObj(trusteeMissing));
  const infinityKey = base();
  infinityKey.trustees[0].transport_key = '00'.repeat(33);
  invalid(() => ElectionConfig.fromObj(infinityKey));
});

test('election: validate, toObj and electionId refuse what the constructor lets through', () => {
  assert.equal(toHex(build().electionId), V.fixtures[0].election_id);
  const trustee = build().trustees[0];
  for (const changes of [
    { candidates: 'AdaGrace' },
    { candidates: new Set(['Ada', 'Grace']) },
    { trustees: [{ name: 'x', signKey: trustee.signKey, transportKey: trustee.transportKey }] },
    { trustees: [new TrusteeInfo('t', trustee.signKey, INFINITY)] },
    { trustees: [new TrusteeInfo('t', trustee.signKey, null)] },
    { trustees: [trustee, new TrusteeInfo('other name', trustee.signKey, trustee.transportKey)] },
    { registrar: toHex(build().registrar) },
    { registrar: Array.from(build().registrar) },
    { nonce: new Uint8Array(17) },
    { nonce: '00'.repeat(16) },
    { threshold: 0 },
    { ringSize: 2.5 },
    { allowTruncation: undefined },
    { opensAtMs: 2000, closesAtMs: 2000 },
    { title: undefined },
  ]) {
    const config = build(changes);
    invalid(() => config.validate());
    invalid(() => config.toObj());
    invalid(() => config.electionId);
  }
  invalid(() => new ElectionConfig().validate());
  invalid(() => new TrusteeInfo('t', new Uint8Array(32), trustee.transportKey).validate()); // y = 0: small order
  assert.ok(new ValidationError('x') instanceof MediVoteError);
});

test('election: a definition cannot be changed through the object or what it was built from', () => {
  const source = base();
  const config = ElectionConfig.fromObj(source);
  const id = toHex(config.electionId);
  source.candidates[0] = 'Mallory';
  source.trustees.length = 0;
  assert.throws(() => config.candidates.push('Mallory'), TypeError);
  assert.throws(() => {
    'use strict';
    config.title = 'Other';
  }, TypeError);
  assert.throws(() => config.trustees.pop(), TypeError);
  assert.throws(() => {
    'use strict';
    config.trustees[0].name = 'Other';
  }, TypeError);
  assert.equal(toHex(config.electionId), id);
  const bytes = fromHex(base().nonce);
  const built = build({ nonce: bytes });
  bytes[0] ^= 1;
  assert.equal(toHex(built.electionId), id);
});

test('election: clean text is decided by code points, as in Python', () => {
  assert.equal(isCleanText('a', 1, 1), true);
  assert.equal(isCleanText('\u{1f600}', 1, 1), true); // one character, two UTF-16 units
  assert.equal(isCleanText('\u{1f600}\u{1f600}', 1, 1), false);
  assert.equal(isCleanText('', 0, 5), true);
  assert.equal(isCleanText('', 1, 5), false);
  assert.equal(isCleanText('a b', 1, 5), true);
  assert.equal(isCleanText('x'.repeat(1000), 1, 100), false);
  for (const bad of [
    ' a', 'a ', '\u00a0a', 'a\u3000', 'a\u2003', 'a\tb', 'a\nb', 'a\u007fb', 'a\u0085b', 'a\u061cb', 'a\u200bb',
    'a\u200eb', 'a\u200fb', 'a\u2028b', 'a\u2029b', 'a\u202ab', 'a\u202eb', 'a\u2060b', 'a\u2066b', 'a\u2069b',
    'a\ufeffb', 'a\ud800', '\udc00a', 'a\ud800b',
    // Brought over from the reviewed Python rules: invisible and filler
    // characters, noncharacters, and invisible characters at either end.
    'a\u00adb', 'a\u034fb', 'a\u115fb', 'a\u3164b', 'a\ufffeb', 'a\uffffb', 'a\u{1fffe}b', 'a\u{e0041}b',
    'a\u206ab', 'a\ufdd0b', '\u2800a', 'a\u2800', '\u200da', 'a\u200d', '\u200ca', 'a\u200c', '\ufe0fa',
  ]) {
    assert.equal(isCleanText(bad, 1, 20), false, JSON.stringify(bad));
  }
  // (A soft hyphen inside a name used to be listed here: Python now refuses it.)
  for (const fine of ['a\u200ab', 'a\u00a0b', 'e\u0301', 'a\u200db', 'a\u200cb', '\u05d0\u05d1', 'a\u2800b', 'a\ufe0f']) {
    assert.equal(isCleanText(fine, 1, 20), true, JSON.stringify(fine));
  }
  for (const value of [5, null, undefined, ['a'], { length: 1 }]) assert.equal(isCleanText(value, 0, 20), false);
});

test('election: small helpers', () => {
  assert.deepEqual(BALLOT_MODES, ['encrypted_ranking', 'pairwise']);
  assert.equal(RULES.length, 7);
  assert.equal(ruleNeedsRankings('irv'), true);
  assert.equal(ruleNeedsRankings('condorcet_irv'), true);
  assert.equal(ruleNeedsRankings('schulze'), false);
  invalid(() => ruleNeedsRankings('plurality'));
  assert.equal(isChainId('a'), true);
  assert.equal(isChainId('a-1'), true);
  assert.equal(isChainId('a\n'), false);
  assert.equal(isChainId('A'), false);
  assert.equal(isChainId(5), false);
  const id = fromHex(V.fixtures[0].election_id);
  assert.equal(checkElectionId(id), id);
  for (const value of [new Uint8Array(31), new Uint8Array(33), V.fixtures[0].election_id, null, Array.from(id)]) {
    invalid(() => checkElectionId(value));
  }
});
