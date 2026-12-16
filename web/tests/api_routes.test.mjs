// The election routes of the node client, against a stub.
//
// Every election route of the node answers `{"height": h, "data": view}`.
// The routes themselves are being added to the node while this is written, so
// these tests pin the paths and the envelope against a stub; the routes the
// node already has are tested against a real node (node_live.test.mjs, run by
// tests/interop/test_js_node_interop.py).

import test from 'node:test';
import assert from 'node:assert/strict';

import { ApiError, ChainError, MAX_PAGE, NodeClient, PATHS } from '../js/medivote/api.mjs';
import { toHex } from '../js/medivote/codec.mjs';

const ID = 'ab'.repeat(32);
const OTHER = 'cd'.repeat(32);

/** A node that answers every path in `answers` with status 200 and its body, and anything else with the node's 404. */
function stub(answers) {
  const asked = [];
  const fetch = async (url, init) => {
    const { pathname, search } = new URL(url);
    asked.push({ path: pathname + search, method: init.method });
    const found = Object.hasOwn(answers, pathname + search);
    const body = found ? answers[pathname + search] : { error: { code: 'not_found', message: 'no such route' } };
    return { ok: found, status: found ? 200 : 404, text: async () => JSON.stringify(body) };
  };
  return { client: new NodeClient('http://127.0.0.1:1', { fetch }), asked };
}

test('routes: the table holds every election route, spelled as the node spells it', () => {
  assert.deepEqual(Object.keys(PATHS), [
    'status', 'block', 'submitTx', 'tx', 'state',
    'elections', 'election', 'ceremony', 'roll', 'ring', 'ballots', 'decryption', 'positions', 'result', 'explanation',
  ]);
  assert.equal(PATHS.elections(), '/v1/elections');
  assert.equal(PATHS.election(ID), `/v1/elections/${ID}`);
  assert.equal(PATHS.ceremony(ID), `/v1/elections/${ID}/ceremony`);
  assert.equal(PATHS.roll(ID), `/v1/elections/${ID}/roll`);
  assert.equal(PATHS.ring(ID, 3), `/v1/elections/${ID}/rings/3`);
  assert.equal(PATHS.ballots(ID, 0, 50), `/v1/elections/${ID}/ballots?start=0&limit=50`);
  assert.equal(PATHS.decryption(ID, 10, 5), `/v1/elections/${ID}/decryption?start=10&limit=5`);
  assert.equal(PATHS.positions(ID, 7, 100), `/v1/elections/${ID}/positions?first=7&limit=100`);
  assert.equal(PATHS.result(ID), `/v1/elections/${ID}/result`);
  assert.equal(PATHS.explanation(ID), `/v1/elections/${ID}/explanation`);
  assert.equal(MAX_PAGE, 512, 'the node refuses a larger page (MAX_LIMIT in medivote/node/routes.py)');
  assert.ok(Object.isFrozen(PATHS));
});

test('routes: an answer is {height, data} and nothing else', async () => {
  const good = { height: 4, data: { election_id: ID, anything: [1, 2] } };
  assert.deepEqual(await stub({ '/v1/x': good }).client.view('/v1/x'), good);
  const bad = [
    { election_id: ID, anything: 1 }, // the bare view, without the envelope
    { height: 4 },
    { data: {} },
    { height: 4, data: {}, extra: 1 },
    { height: '4', data: {} },
    { height: -1, data: {} },
    { height: 1.5, data: {} },
    { height: 4, data: null },
    { height: 4, data: 'text' },
    { height: 4, data: 7 },
  ];
  for (const body of bad) {
    await assert.rejects(stub({ '/v1/x': body }).client.view('/v1/x'), ChainError, JSON.stringify(body));
  }
  // The node's 404 is an ApiError that keeps its status and code.
  await assert.rejects(stub({}).client.view('/v1/x'), (error) => error instanceof ApiError && error.status === 404 && error.code === 'not_found');
});

test('routes: the list of elections', async () => {
  const rows = [{ election_id: ID, status: 'open' }, { election_id: OTHER, status: 'tallied' }];
  const { client, asked } = stub({ '/v1/elections': { height: 9, data: rows } });
  assert.deepEqual(await client.elections(), { height: 9, elections: rows });
  assert.deepEqual(asked, [{ path: '/v1/elections', method: 'GET' }]);
  await assert.rejects(stub({ '/v1/elections': { height: 9, data: { not: 'a list' } } }).client.elections(), ChainError);
  await assert.rejects(stub({ '/v1/elections': { height: 9, data: ['text'] } }).client.elections(), ChainError);
});

test('routes: ceremony, roll, ballots, decryption and positions are asked where the node serves them', async () => {
  const view = (kind) => ({ height: 12, data: { election_id: ID, kind } });
  const { client, asked } = stub({
    [`/v1/elections/${ID}/ceremony`]: view('ceremony'),
    [`/v1/elections/${ID}/roll`]: view('roll'),
    [`/v1/elections/${ID}/ballots?start=0&limit=100`]: view('ballots'),
    [`/v1/elections/${ID}/ballots?start=20&limit=10`]: view('ballots-page'),
    [`/v1/elections/${ID}/decryption?start=3&limit=2`]: view('decryption'),
    [`/v1/elections/${ID}/positions?first=5&limit=${MAX_PAGE}`]: view('positions'),
  });
  for (const [kind, first, limit, expected] of [
    ['ceremony', undefined, undefined, 'ceremony'],
    ['roll', undefined, undefined, 'roll'],
    ['ballots', undefined, undefined, 'ballots'],
    ['ballots', 20, 10, 'ballots-page'],
    ['decryption', 3, 2, 'decryption'],
    ['positions', 5, MAX_PAGE, 'positions'],
  ]) {
    const answer = await client.electionView(kind, ID, first, limit);
    assert.equal(answer.height, 12);
    assert.equal(answer.data.kind, expected);
    // Nothing in these views is proved: the one check says so and is not "verified".
    assert.equal(answer.checks.length, 1);
    assert.equal(answer.checks[0].ok, null);
  }
  assert.equal(asked.length, 6);
  assert.ok(asked.every((item) => item.method === 'GET'));

  // Refused before anything is asked: an unknown view, a malformed id, a page out of range.
  const before = asked.length;
  await assert.rejects(client.electionView('secrets', ID), ApiError);
  await assert.rejects(client.electionView('roll', 'AB'.repeat(32)), ApiError);
  await assert.rejects(client.electionView('roll', `${ID}/../../v1/status`), ApiError);
  for (const [first, limit] of [[-1, 10], [0, 0], [0, MAX_PAGE + 1], [1.5, 10], ['0', 10], [0, '10&x=1']]) {
    await assert.rejects(client.electionView('ballots', ID, first, limit), ApiError, `${first}/${limit}`);
  }
  assert.equal(asked.length, before);

  // A view of another election than the one asked for is refused.
  const lying = stub({ [`/v1/elections/${ID}/roll`]: { height: 1, data: { election_id: OTHER } } });
  await assert.rejects(lying.client.electionView('roll', ID), ChainError);
  await assert.rejects(stub({ [`/v1/elections/${ID}/roll`]: { height: 1, data: [] } }).client.electionView('roll', ID), ChainError);
});

test('routes: a result without a proof is the node\'s word, never "verified"', async () => {
  const result = { winner: 'Ada' };
  const data = { closed_height: 8, election_id: ID, failure: null, finished_height: 9, result, status: 'tallied' };
  const { client, asked } = stub({
    [`/v1/elections/${ID}/result`]: { height: 9, data },
    // The node's answer for a state key it does not have.
    [`/v1/state?key=${encodeURIComponent(`election/${ID}/result`)}`]: { height: 9, key: `election/${ID}/result`, proof: null, state_root: '00'.repeat(32), value: null },
  });
  const answer = await client.result(ID);
  assert.equal(answer.status, 'tallied');
  assert.deepEqual(answer.result, result);
  assert.equal(answer.height, 9);
  assert.equal(answer.checks.length, 1);
  assert.equal(answer.checks[0].ok, null);
  assert.deepEqual(asked.map((item) => item.path), [`/v1/elections/${ID}/result`, `/v1/state?key=election%2F${ID}%2Fresult`]);

  // No result yet: nothing to check, and nothing claimed.
  const open = stub({ [`/v1/elections/${ID}/result`]: { height: 3, data: { ...data, result: null, status: 'open' } } });
  assert.deepEqual(await open.client.result(ID), { status: 'open', failure: null, result: null, height: 3, checks: [] });
  // A failed election says why, in the node's words.
  const failure = { reason: 'not enough trustees' };
  const failed = stub({ [`/v1/elections/${ID}/result`]: { height: 3, data: { ...data, result: null, status: 'failed', failure } } });
  assert.deepEqual((await failed.client.result(ID)).failure, failure);
  // Another election's result is refused.
  await assert.rejects(stub({ [`/v1/elections/${ID}/result`]: { height: 9, data: { ...data, election_id: OTHER } } }).client.result(ID), ChainError);
  await assert.rejects(client.result('not an id'), ApiError);
});

test('routes: a block answer that is not the hex of a canonical block is refused, never half-read', async () => {
  const enc = (text) => toHex(new TextEncoder().encode(text));
  const bodies = [
    { block: 'zz' }, { block: '' }, { block: 7 }, { block: null }, {}, { block: 'ABCD' }, { block: 'abc' },
    { block: enc('[]') },
    { block: enc(' {}') }, // not canonical
    { block: enc('{"header":1,"last_commit":null,"txs":[]}') },
    { block: enc('{"header":{},"last_commit":null,"txs":{}}') },
    { block: enc('{"extra":1,"header":{},"last_commit":null,"txs":[]}') },
    { block: { header: {}, last_commit: null, txs: [] } }, // the object itself, which the node never sends
  ];
  for (const body of bodies) {
    const { client } = stub({ '/v1/blocks/1': body });
    await assert.rejects(client.header(1), ChainError, JSON.stringify(body));
  }
  await assert.rejects(stub({}).client.header(1), (error) => error instanceof ApiError && error.status === 404);
  for (const height of [0, -1, 1.5, '1', null]) await assert.rejects(stub({}).client.header(height), ApiError);
});

test('routes: a state answer for another key, or a proof without a height, is refused', async () => {
  const path = `/v1/state?key=${encodeURIComponent('counter/a')}`;
  const absent = { height: 5, key: 'counter/a', proof: null, state_root: '00'.repeat(32), value: null };
  const fine = await stub({ [path]: absent }).client.state('counter/a');
  assert.deepEqual({ value: fine.value, height: fine.height, absent: fine.absent, ok: fine.checks[0].ok }, { value: null, height: 5, absent: true, ok: null });
  // The node's `value` is never used: a value without a proof is still nothing.
  const claimed = await stub({ [path]: { ...absent, value: 41 } }).client.state('counter/a');
  assert.equal(claimed.value, null);
  assert.equal(claimed.checks[0].ok, null);
  await assert.rejects(stub({ [path]: { ...absent, key: 'counter/b' } }).client.state('counter/a'), ChainError);
  const proof = { index: 0, key: 'counter/a', path: [], size: 1, value: '31' };
  await assert.rejects(stub({ [path]: { ...absent, proof: { ...proof, key: 'counter/b' } } }).client.state('counter/a'), ChainError);
  await assert.rejects(stub({ [path]: { ...absent, proof, height: null } }).client.state('counter/a'), ChainError);
  await assert.rejects(stub({ [path]: { ...absent, proof: 'yes' } }).client.state('counter/a'), ChainError);
  // The node's refusal of a key is "no proof" for the page, with the node's message.
  const refused = await stub({}).client.state('counter/a');
  assert.equal(refused.checks[0].ok, null);
  assert.match(refused.checks[0].detail, /no such route/);
});

test('routes: the explanation is the node\'s word, and "no result yet" is not an error', async () => {
  const explanation = { candidates: ['Ada', 'Ben'], facts: { winner: 0 }, sections: [], title: 'How this election was counted', version: 1 };
  const { client, asked } = stub({ [`/v1/elections/${ID}/explanation`]: { height: 14, data: explanation } });
  const answer = await client.explanation(ID);
  assert.deepEqual({ found: answer.found, explanation: answer.explanation, height: answer.height }, { found: true, explanation, height: 14 });
  assert.equal(answer.checks.length, 1);
  assert.equal(answer.checks[0].ok, null, 'never "verified": nothing proves an explanation');
  assert.deepEqual(asked, [{ path: `/v1/elections/${ID}/explanation`, method: 'GET' }]);
  // The node's 404 (no such election, no result yet, or a node without the route).
  assert.deepEqual(await stub({}).client.explanation(ID), { found: false });
  // Anything else is an error: another status, a bare object, a list, an id that is not one.
  const failing = async (url) => ({ ok: false, status: 500, text: async () => JSON.stringify({ error: { code: 'internal', message: 'internal error' } }) });
  await assert.rejects(new NodeClient('http://127.0.0.1:1', { fetch: failing }).explanation(ID), (error) => error instanceof ApiError && error.status === 500);
  await assert.rejects(stub({ [`/v1/elections/${ID}/explanation`]: explanation }).client.explanation(ID), ChainError);
  await assert.rejects(stub({ [`/v1/elections/${ID}/explanation`]: { height: 1, data: [explanation] } }).client.explanation(ID), ChainError);
  await assert.rejects(client.explanation('AB'.repeat(32)), ApiError);
  await assert.rejects(client.explanation(`${ID}/../result`), ApiError);
});
