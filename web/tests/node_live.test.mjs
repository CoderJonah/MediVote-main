// The node client against a real Python node.
//
// Skipped unless MEDIVOTE_NODE_URL (an http://127.0.0.1:<port> origin) and
// MEDIVOTE_NODE_GENESIS (the path of that chain's genesis file) are set:
// tests/interop/test_js_node_interop.py starts a one-validator node with the
// toy handlers of tests/unit/test_node_support.py, sets them and runs this
// file.  With MEDIVOTE_NODE_OUT set, what was seen is written there as JSON,
// and the Python test compares it with the node's own store.
//
// The node, not this client, is the reference: every shape asserted here is
// what medivote/node/rpc.py sends.

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';

import { ApiError, ChainError, Genesis, NodeClient, PATHS, noneFailed } from '../js/medivote/api.mjs';
import { toHex } from '../js/medivote/codec.mjs';
import { unsignedTx } from '../js/medivote/tx.mjs';

const URL_ = process.env.MEDIVOTE_NODE_URL;
const GENESIS = process.env.MEDIVOTE_NODE_GENESIS;
const OUT = process.env.MEDIVOTE_NODE_OUT;
const COUNTER = process.env.MEDIVOTE_NODE_COUNTER ?? 'live';
const skip = URL_ && GENESIS ? false : 'needs MEDIVOTE_NODE_URL and MEDIVOTE_NODE_GENESIS (see tests/interop/test_js_node_interop.py)';

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const allTrue = (checks) => checks.every((item) => item.ok === true);

async function apiError(promise, status, code) {
  await assert.rejects(promise, (error) => {
    assert.ok(error instanceof ApiError, `an ApiError, not ${error?.constructor?.name}: ${error?.message}`);
    assert.equal(error.status, status);
    assert.equal(error.code, code);
    assert.equal(typeof error.message, 'string');
    return true;
  });
}

test('node client against a real node: status, blocks, a transaction, state, errors', { skip }, async () => {
  assert.match(URL_, /^http:\/\/127\.0\.0\.1:\d+$/, 'only a loopback node is ever asked');
  const genesis = Genesis.decode(new Uint8Array(readFileSync(GENESIS)));
  const client = new NodeClient(URL_, { genesis });
  const seen = {};

  // -- status: the node's word, in the node's shape
  const status = await client.status();
  assert.deepEqual(Object.keys(status).sort(), ['chain_id', 'genesis_hash', 'height', 'time_ms', 'tip_hash', 'validators_hash']);
  assert.equal(status.chain_id, genesis.chainId);
  assert.equal(status.genesis_hash, toHex(genesis.hash));
  assert.equal(status.validators_hash, toHex(genesis.validatorsHash));
  assert.ok(Number.isInteger(status.height) && status.height >= 3, `a few blocks are committed (height ${status.height})`);
  seen.status = status;

  // -- blocks: decoded from the hex the node sends, the commit verified under the genesis validators
  seen.blocks = [];
  for (const height of [1, 2, status.height]) {
    const { header, txCount, checks } = await client.header(height);
    assert.equal(header.height, height);
    assert.equal(header.chainId, genesis.chainId);
    assert.equal(checks.length, 1);
    assert.equal(checks[0].ok, true, `block ${height}: ${checks[0].detail}`);
    seen.blocks.push({ height, hash: toHex(header.hash), state_root: toHex(header.stateRoot), tx_root: toHex(header.txRoot), tx_count: txCount });
  }
  assert.equal(seen.blocks[2].hash, status.tip_hash, 'the tip the status named is the block at that height');

  // The same block is refused under another chain's genesis: the check fails, it does not pass unverified.
  const otherGenesis = Genesis.decode(new Uint8Array(readFileSync(process.env.MEDIVOTE_NODE_OTHER_GENESIS ?? GENESIS)));
  if (process.env.MEDIVOTE_NODE_OTHER_GENESIS) {
    const stranger = new NodeClient(URL_, { genesis: otherGenesis });
    const { checks } = await stranger.header(1);
    assert.equal(checks[0].ok, false, 'a commit by validators the genesis file does not name proves nothing');
    assert.equal(noneFailed(checks), false);
  }

  // -- a transaction: submitted, found, proven
  const tx = unsignedTx(genesis.chainId, 'counter_bump', { counter: COUNTER, n: 1 });
  const sent = await client.submitTx(tx);
  assert.equal(sent.txId, toHex(tx.txId));
  let found = { found: false };
  for (let i = 0; i < 400 && !found.found; i++) {
    found = await client.tx(sent.txId);
    if (!found.found) await sleep(25);
  }
  assert.equal(found.found, true, 'the transaction was committed');
  assert.deepEqual(found.tx.encode(), tx.encode());
  assert.ok(allTrue(found.checks), JSON.stringify(found.checks));
  assert.equal(found.checks.length, 3, 'the bytes, the inclusion proof and the commit');
  seen.tx = { tx_id: sent.txId, content_id: sent.contentId, height: found.height, index: found.index, time_ms: found.timeMs };

  // Sent again, the node refuses it (already committed) in its error shape.
  await apiError(client.submitTx(tx), 400, 'invalid_tx');

  // -- state: a value proven under the state root of a verified header
  let state = null;
  for (let i = 0; i < 400; i++) {
    state = await client.state(`counter/${COUNTER}`);
    if (state.value !== null) break;
    await sleep(25);
  }
  assert.equal(state.value, 1);
  assert.ok(state.height >= found.height);
  assert.ok(allTrue(state.checks), JSON.stringify(state.checks));
  assert.equal(state.checks.length, 2, 'the proof and the commit of the header it is under');
  seen.state = { key: `counter/${COUNTER}`, value: state.value, height: state.height };

  const meta = await client.state('meta/last');
  assert.ok(allTrue(meta.checks), JSON.stringify(meta.checks));
  assert.deepEqual(Object.keys(meta.value).sort(), ['height', 'proposer', 'time_ms']);
  assert.equal(meta.value.height, meta.height, 'the entry the block wrote about itself is proved under that block');
  seen.meta = { height: meta.height, value: meta.value };

  // A key the state does not have: the node answers 200 with a null proof, and the client claims nothing.
  const missing = await client.state('counter/never-bumped');
  assert.equal(missing.value, null);
  assert.equal(missing.absent, true);
  assert.equal(missing.checks.length, 1);
  assert.equal(missing.checks[0].ok, null);
  const raw = await client.request(PATHS.state('counter/never-bumped'));
  assert.deepEqual(Object.keys(raw).sort(), ['height', 'key', 'proof', 'state_root', 'value']);
  assert.equal(raw.proof, null);
  assert.equal(raw.value, null);

  // -- the 404 and error shapes
  await apiError(client.request(PATHS.block(status.height + 100000)), 404, 'not_found');
  await apiError(client.header(status.height + 100000), 404, 'not_found');
  await apiError(client.request('/v1/blocks/0'), 400, 'bad_height');
  await apiError(client.request('/v1/blocks/abc'), 400, 'bad_height');
  await apiError(client.request('/v1/nothing-here'), 404, 'not_found');
  await apiError(client.request(PATHS.tx('ab'.repeat(32))), 404, 'not_found');
  assert.deepEqual(await client.tx('ab'.repeat(32)), { found: false });
  await apiError(client.request('/v1/txs/' + 'AB'.repeat(32)), 400, 'bad_tx_id');
  await apiError(client.request('/v1/state?key='), 400, 'bad_key');
  await apiError(client.request('/v1/state'), 400, 'bad_key');
  await apiError(client.request(PATHS.submitTx(), { tx: 'zz' }), 400, 'invalid_tx');
  await apiError(client.request(PATHS.submitTx(), { nothing: 1 }), 400, 'bad_request');
  await apiError(client.request(PATHS.submitTx(), { tx: toHex(unsignedTx('another-chain', 'counter_bump', { counter: COUNTER, n: 2 }).encode()) }), 400, 'invalid_tx');
  await apiError(client.request(PATHS.submitTx(), { tx: toHex(unsignedTx(genesis.chainId, 'counter_bump', { counter: COUNTER, n: 7 }).encode()) }), 400, 'invalid_tx');
  // A state key the node refuses is "no proof", not a crash, in the page's view.
  const refused = await client.state('Not A Key');
  assert.equal(refused.value, null);
  assert.equal(refused.checks[0].ok, null);

  // Election routes: this toy node has no election handlers, so a 404 in the
  // node's shape (or, once the routes exist, a 404 for an unknown election).
  await apiError(client.election('cd'.repeat(32)), 404, 'not_found');
  await apiError(client.result('cd'.repeat(32)), 404, 'not_found');
  await apiError(client.ring('cd'.repeat(32), 0), 404, 'not_found');
  seen.elections_route = await client.elections().then(
    (rows) => ({ ok: true, count: rows.elections.length }),
    (error) => {
      assert.ok(error instanceof ApiError || error instanceof ChainError);
      return { ok: false, status: error.status ?? null, code: error.code ?? null };
    },
  );

  if (OUT) writeFileSync(OUT, JSON.stringify(seen));
});
