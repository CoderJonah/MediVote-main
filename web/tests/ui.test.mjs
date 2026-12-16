// api.mjs (the node client and its light-client checks), the page's logic
// (web/ui/*.mjs) and the page itself (index.html, app.mjs, style.css).
//
// No browser runs here.  The client is tested against a chain made by the
// Python code (tests/vectors/ballot_v1.json, "chain") and against a small
// node written below; the page script is driven through a stand-in document
// that implements only the handful of DOM calls app.mjs makes.  That proves
// the wiring and the flow, not how a real browser lays the page out, applies
// the Content-Security-Policy or saves a file.

import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  ApiError,
  ChainError,
  Genesis,
  Header,
  MAX_RESPONSE_BYTES,
  MAX_STATE_VALUE_BYTES,
  NodeClient,
  PATHS,
  STATE_KEYS,
  check,
  checkWord,
  combine,
  decodeCommit,
  decodeStateProof,
  decodeTxProof,
  nodeOrigin,
  precommitSignBytes,
  verifyCommit,
  verifyStateProof,
} from '../js/medivote/api.mjs';
import { RankedBallot, ballotContext, decodeRanking, verifyRankedBallot } from '../js/medivote/ballot.mjs';
import { canonicalBytes, fromHex, hashObj, taggedHash, toHex } from '../js/medivote/codec.mjs';
import { ElectionConfig } from '../js/medivote/election.mjs';
import { decrypt } from '../js/medivote/elgamal.mjs';
import { Point, scalarFromHex } from '../js/medivote/group.mjs';
import { concatBytes } from '../js/medivote/hash.mjs';
import * as kem from '../js/medivote/kem.mjs';
import { VoterKey } from '../js/medivote/keyfile.mjs';
import { merkleProof, merkleRoot, verifyMerkleProof } from '../js/medivote/merkle.mjs';
import { PairwiseBallot, rankingBits, verifyPairwiseBallot } from '../js/medivote/pairwise.mjs';
import { RollEntry, assignRings, verifyPossession } from '../js/medivote/roll.mjs';
import { Tx, unsignedTx } from '../js/medivote/tx.mjs';
import { KEY_FILE_NAME, RECEIPT_FILE_NAME, start } from '../app.mjs';
import * as rank from '../ui/ranking.mjs';
import { agreementSentence, condorcetWinner, explainedResult, parseExplanation, summariseResult } from '../ui/result.mjs';
import { FlowError, VotingSession, decodeReceipt, encodeReceipt, explain, formatTime } from '../ui/session.mjs';
import { FakeDocument } from './fake_dom.mjs';
import { u } from './helpers.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const web = join(here, '..');
const VECTORS = JSON.parse(readFileSync(join(here, '..', '..', 'tests', 'vectors', 'ballot_v1.json'), 'utf8'));
const C = VECTORS.deterministic.chain;
const GENESIS_BYTES = u(C.genesis);
const PASSWORD = 'a long test password'; // protects test keys only
const SMALL = { scryptN: 1024 };

const text = (bytes) => new TextDecoder().decode(bytes);
const flip = (hex) => (hex[0] === '0' ? '1' : '0') + hex.slice(1);
const clone = (obj) => JSON.parse(JSON.stringify(obj));
const fixtureRaw = (name) => VECTORS.deterministic.elections.fixtures.find((item) => item.name === name);

function reply(status, body) {
  return { ok: status >= 200 && status < 300, status, text: async () => (typeof body === 'string' ? body : JSON.stringify(body)) };
}

// -- the light client against a chain made by Python ---------------------------------------------------

test('api: the genesis document, header hashes and vote bytes agree with Python', () => {
  const genesis = Genesis.decode(GENESIS_BYTES);
  assert.equal(genesis.chainId, 'vectors-chain');
  assert.equal(toHex(genesis.hash), C.genesis_hash);
  assert.equal(toHex(genesis.validatorsHash), C.validators_hash);
  assert.equal(genesis.quorumPower, C.quorum_power);
  assert.equal(genesis.totalPower, C.total_power);
  assert.equal(genesis.validators.length, 4);
  assert.equal(genesis.powerOf(new Uint8Array(32).fill(9)), 0);
  for (const item of C.blocks) {
    const header = Header.fromObj(item.block.header);
    assert.equal(toHex(header.hash), item.block_hash);
    assert.equal(toHex(header.validatorsHash), C.validators_hash);
  }
  const first = Header.fromObj(C.blocks[0].block.header);
  assert.equal(toHex(precommitSignBytes(genesis.chainId, 1, 0, first.hash)), C.vote_sign_bytes);
  assert.equal(toHex(first.prevHash), C.genesis_hash);
});

test('api: commits made by Python verify; every bad one Python refuses is refused here', async () => {
  const genesis = Genesis.decode(GENESIS_BYTES);
  const headers = C.blocks.map((item) => Header.fromObj(item.block.header));
  for (let i = 0; i < headers.length; i++) {
    assert.equal(await verifyCommit(decodeCommit(C.blocks[i].commit), headers[i], genesis), true);
  }
  // A commit is for one block only.
  assert.equal(await verifyCommit(decodeCommit(C.blocks[0].commit), headers[1], genesis), false);
  assert.ok(C.bad_commits_for_block_1.length >= 12);
  for (const bad of C.bad_commits_for_block_1) {
    assert.equal(await verifyCommit(decodeCommit(bad.commit), headers[0], genesis), false, bad.why);
  }
  // A header that names another validator set or chain is not this chain's block.
  const otherSet = Header.fromObj({ ...C.blocks[0].block.header, validators_hash: flip(C.validators_hash) });
  assert.equal(await verifyCommit(decodeCommit(C.blocks[0].commit), otherSet, genesis), false);
  for (const junk of [null, {}, { signatures: 'x' }]) assert.equal(await verifyCommit(junk, headers[0], genesis), false);
  assert.equal(await verifyCommit(decodeCommit(C.blocks[0].commit), headers[0], null), false);
});

test('api: without Ed25519 in Web Crypto a commit is "not verified", never "verified"', async () => {
  const genesis = Genesis.decode(GENESIS_BYTES);
  const header = Header.fromObj(C.blocks[0].block.header);
  const subtle = globalThis.crypto.subtle;
  const original = subtle.importKey;
  subtle.importKey = async () => {
    throw Object.assign(new Error('Unrecognized algorithm name'), { name: 'NotSupportedError' });
  };
  try {
    assert.equal(await verifyCommit(decodeCommit(C.blocks[0].commit), header, genesis), null);
    // Structural failures are still failures.
    assert.equal(await verifyCommit(decodeCommit(C.bad_commits_for_block_1[2].commit), header, genesis), false);
  } finally {
    subtle.importKey = original;
  }
  assert.equal(await verifyCommit(decodeCommit(C.blocks[0].commit), header, genesis), true);
});

test('api: transaction and state proofs made by Python verify; changed ones do not', () => {
  const header = Header.fromObj(C.blocks[0].block.header);
  assert.equal(toHex(header.stateRoot), C.state_root);
  for (const item of C.tx_proofs) {
    const tx = Tx.decode(fromHex(item.tx));
    assert.equal(toHex(tx.txId), item.tx_id);
    for (const form of [item.proof, { path: item.proof, size: item.size }]) {
      const { size, path } = decodeTxProof(form, item.size);
      assert.equal(verifyMerkleProof(header.txRoot, tx.encode(), item.index, size, path), true);
      assert.equal(verifyMerkleProof(header.txRoot, tx.encode(), (item.index + 1) % size, size, path), false);
      assert.equal(verifyMerkleProof(header.stateRoot, tx.encode(), item.index, size, path), false);
    }
    assert.throws(() => decodeTxProof(item.proof, item.size + 1 === 0 ? 1 : 0), (error) => error instanceof ChainError);
    assert.throws(() => decodeTxProof({ path: item.proof, size: item.size + 1 }, item.size), (error) => error instanceof ChainError);
    assert.throws(() => decodeTxProof('proof', item.size), (error) => error instanceof ChainError);
    assert.throws(() => decodeTxProof(['zz'], item.size), (error) => error instanceof ChainError);
  }
  assert.ok(C.state_proofs.length >= 6);
  for (const item of C.state_proofs) {
    const proof = decodeStateProof(item.proof);
    assert.equal(proof.key, item.key);
    assert.deepEqual(proof.decodedValue, item.value);
    assert.equal(verifyStateProof(proof, header.stateRoot), true);
    assert.equal(verifyStateProof(proof, header.txRoot), false);
    // Another value, another key, another position: each breaks the proof.
    const otherValue = decodeStateProof({ ...item.proof, value: toHex(canonicalBytes([item.value])) });
    assert.equal(verifyStateProof(otherValue, header.stateRoot), false);
    const otherKey = decodeStateProof({ ...item.proof, key: item.proof.key + 'x' });
    assert.equal(verifyStateProof(otherKey, header.stateRoot), false);
    const otherIndex = decodeStateProof({ ...item.proof, index: (item.proof.index + 1) % item.proof.size });
    assert.equal(verifyStateProof(otherIndex, header.stateRoot), false);
    if (item.proof.path.length > 0) {
      const otherPath = decodeStateProof({ ...item.proof, path: [flip(item.proof.path[0]), ...item.proof.path.slice(1)] });
      assert.equal(verifyStateProof(otherPath, header.stateRoot), false);
    }
  }
  const good = C.state_proofs[0].proof;
  for (const bad of [
    null,
    { ...good, extra: 1 },
    { ...good, key: '' },
    { ...good, key: 'café' },
    { ...good, index: -1 },
    { ...good, size: 1.5 },
    { ...good, path: 'x' },
    { ...good, path: ['00'] },
    { ...good, value: 'zz' },
    { ...good, value: toHex(u('{"b":1, "a":2}')) },
  ]) {
    assert.throws(() => decodeStateProof(bad), (error) => error instanceof ChainError);
  }
  for (const junk of [null, {}, { key: 'k', value: 'x', path: [] }]) assert.equal(verifyStateProof(junk, header.stateRoot), false);
  // A value is at most MAX_STATE_VALUE_BYTES of canonical JSON.
  const big = (length) => ({ ...good, value: toHex(canonicalBytes('v'.repeat(length - 2))) });
  assert.equal(decodeStateProof(big(MAX_STATE_VALUE_BYTES)).decodedValue.length, MAX_STATE_VALUE_BYTES - 2);
  assert.throws(() => decodeStateProof(big(MAX_STATE_VALUE_BYTES + 1)), (error) => error instanceof ChainError && error.message === 'malformed state proof value');
});

test('api: a genesis document must be canonical, sorted and free of weak keys', () => {
  const obj = JSON.parse(C.genesis);
  const decode = (changed) => Genesis.decode(canonicalBytes(changed));
  assert.equal(toHex(decode(obj).hash), C.genesis_hash);
  const refused = (data) => assert.throws(() => Genesis.decode(data), (error) => error instanceof ChainError);
  refused(u(JSON.stringify(obj, null, 1)));
  refused(u(C.genesis + '\n'));
  refused(C.genesis);
  refused(u('[]'));
  refused(canonicalBytes({ ...obj, extra: 1 }));
  refused(canonicalBytes({ ...obj, chain_id: 'Vectors' }));
  refused(canonicalBytes({ ...obj, genesis_time_ms: -1 }));
  refused(canonicalBytes({ ...obj, admins: [obj.admins[0], obj.admins[0]] }));
  refused(canonicalBytes({ ...obj, validators: obj.validators.map((v, i) => (i === 0 ? { ...v, name: 'n'.repeat(65) } : v)) }));
  assert.equal(decode({ ...obj, validators: obj.validators.map((v, i) => (i === 0 ? { ...v, name: 'n'.repeat(64) } : v)) }).validators.length, 4);
  refused(canonicalBytes({ ...obj, validators: [] }));
  refused(canonicalBytes({ ...obj, validators: [...obj.validators].reverse() }));
  refused(canonicalBytes({ ...obj, validators: [obj.validators[0], obj.validators[0]] }));
  refused(canonicalBytes({ ...obj, validators: [{ ...obj.validators[0], power: 0 }] }));
  refused(canonicalBytes({ ...obj, validators: [{ ...obj.validators[0], power: 1000001 }] }));
  refused(canonicalBytes({ ...obj, validators: [{ ...obj.validators[0], public_key: '01' + '00'.repeat(31) }] })); // small order
  refused(canonicalBytes({ ...obj, validators: [{ ...obj.validators[0], public_key: 'abcd' }] }));
  refused(canonicalBytes({ ...obj, validators: [{ ...obj.validators[0], more: 1 }] }));
  refused(canonicalBytes({ ...obj, admins: [] }));
  refused(canonicalBytes({ ...obj, admins: ['01' + '00'.repeat(31)] }));
  refused(canonicalBytes({ ...obj, params: {} }));
  // A changed power changes both hashes: the fingerprint the voter compares covers the validator set.
  const changed = decode({ ...obj, validators: obj.validators.map((v, i) => (i === 0 ? { ...v, power: 3 } : v)) });
  assert.notEqual(toHex(changed.hash), C.genesis_hash);
  assert.notEqual(toHex(changed.validatorsHash), C.validators_hash);
});

test('api: headers and commits are decoded strictly', () => {
  const header = C.blocks[0].block.header;
  for (const bad of [
    null,
    { ...header, extra: 1 },
    { ...header, height: 0 },
    { ...header, height: '1' },
    { ...header, time_ms: -1 },
    { ...header, chain_id: 'X' },
    { ...header, state_root: header.state_root.slice(2) },
    { ...header, proposer: header.proposer.toUpperCase() },
  ]) {
    assert.throws(() => Header.fromObj(bad), (error) => error instanceof ChainError);
  }
  const commit = C.blocks[0].commit;
  for (const bad of [
    null,
    { ...commit, extra: 1 },
    { ...commit, round: -1 },
    { ...commit, round: 2 ** 31 },
    { ...commit, height: 1.5 },
    { ...commit, block_hash: 'zz' },
    { ...commit, signatures: 'x' },
    { ...commit, signatures: [{ validator: commit.signatures[0].validator }] },
    { ...commit, signatures: [{ ...commit.signatures[0], extra: 1 }] },
    { ...commit, signatures: [{ ...commit.signatures[0], signature: 'abcd' }] },
  ]) {
    assert.throws(() => decodeCommit(bad), (error) => error instanceof ChainError);
  }
});

test('api: a node address is an origin and nothing more', () => {
  assert.equal(nodeOrigin('https://node.example:8443'), 'https://node.example:8443');
  assert.equal(nodeOrigin(' http://127.0.0.1:8000/ '), 'http://127.0.0.1:8000');
  for (const bad of ['', 'node.example', 'ftp://node.example', 'javascript:alert(1)', 'https://user:pw@node.example', 'https://node.example/path', 'https://node.example/?q=1', 'https://node.example/#x', null, 7]) {
    assert.throws(() => nodeOrigin(bad), (error) => error instanceof ApiError, String(bad));
  }
  assert.throws(() => new NodeClient('https://node.example', { genesis: {} }), (error) => error instanceof ApiError);
  assert.throws(() => new NodeClient('https://node.example', { fetch: null }), (error) => error instanceof ApiError);
});

test('api: every path is in the one table, and requests carry no credentials', async () => {
  const id = 'ab'.repeat(32);
  assert.equal(PATHS.status(), '/v1/status');
  assert.equal(PATHS.block(7), '/v1/blocks/7');
  assert.equal(PATHS.submitTx(), '/v1/txs');
  assert.equal(PATHS.tx(id), `/v1/txs/${id}`);
  assert.equal(PATHS.election(id), `/v1/elections/${id}`);
  assert.equal(PATHS.ring(id, 3), `/v1/elections/${id}/rings/3`);
  assert.equal(PATHS.state('a b/c'), '/v1/state?key=a%20b%2Fc');
  assert.equal(STATE_KEYS.ring(id, 3), `election/${id}/ring/00000003`);
  assert.equal(STATE_KEYS.electionKey(id), `election/${id}/key`);
  assert.equal(STATE_KEYS.image(id, '02' + id), `election/${id}/image/02${id}`);
  assert.equal(STATE_KEYS.result(id), `election/${id}/result`);
  const seen = [];
  const client = new NodeClient('https://node.example', {
    fetch: async (url, init) => {
      seen.push([url, init]);
      return reply(200, { height: 4, chain_id: 'vectors-chain' });
    },
  });
  assert.deepEqual(await client.status(), { height: 4, chain_id: 'vectors-chain' });
  const [url, init] = seen[0];
  assert.equal(url, 'https://node.example/v1/status');
  assert.equal(init.method, 'GET');
  assert.equal(init.credentials, 'omit');
  assert.equal(init.redirect, 'error');
  assert.equal(init.referrerPolicy, 'no-referrer');
  assert.equal(init.cache, 'no-store');
});

test('api: errors of the node are reported as text, whatever it sends', async () => {
  const answer = (status, body) => new NodeClient('https://n.example', { fetch: async () => reply(status, body) }).status();
  const fails = (promise, test_) => assert.rejects(promise, (error) => error instanceof ApiError && (test_ ? test_(error) : true));
  await fails(answer(400, { error: { code: 'invalid_tx', message: 'this key has already voted' } }), (e) => e.code === 'invalid_tx' && e.message === 'this key has already voted' && e.status === 400);
  await fails(answer(200, { error: { code: 'x', message: 'even with status 200' } }), (e) => e.message === 'even with status 200');
  await fails(answer(500, '<html>oops</html>'), (e) => e.status === 500);
  await fails(answer(503, {}), (e) => e.message === 'HTTP status 503');
  await fails(answer(400, { error: { code: 7, message: { html: '<b>' } } }), (e) => e.code === null && e.message === 'HTTP status 400');
  await fails(answer(400, { error: { code: 'c'.repeat(500), message: 'm'.repeat(5000) } }), (e) => e.code.length === 64 && e.message.length === 300);
  await fails(answer(200, '[1,2]'));
  await fails(answer(200, 'null'));
  await fails(answer(200, 'not json'));
  await fails(new NodeClient('https://n.example', { fetch: async () => { throw new TypeError('network down: secret detail'); } }).status(), (e) => e.message === 'the node could not be reached');
  await fails(answer(200, 'not json'), (e) => e.message === 'the node did not answer with JSON');
  // Valid JSON, but more of it than the page will take.
  const huge = JSON.stringify({ height: 1, padding: 'x'.repeat(MAX_RESPONSE_BYTES) });
  await fails(answer(200, huge), (e) => e.message === 'the node sent too much');
  await fails(new NodeClient('https://n.example', { fetch: async () => ({ ok: true, status: 200, text: async () => 7 }) }).status(), (e) => e.message === 'the node sent too much');
  const fine = JSON.stringify({ height: 1, padding: 'x'.repeat(1000) });
  assert.equal((await answer(200, fine)).height, 1);
});

/**
 * A block answer as the node sends it (medivote/node/rpc.py): the hex of the
 * canonical bytes of the block and of its commit.  The fakes below build and
 * change answers as objects and pass them through here last.
 */
function wireBlock(body) {
  const out = { ...body };
  if (body.block !== undefined && typeof body.block !== 'string') out.block = toHex(canonicalBytes(body.block));
  if (body.commit !== undefined && body.commit !== null && typeof body.commit !== 'string') out.commit = toHex(canonicalBytes(body.commit));
  return out;
}

/** A fetch that serves the chain made by Python, optionally changed by `mutate(path, body)`. */
function pythonChain(mutate = (path, body) => body) {
  const byId = new Map(C.tx_proofs.map((item) => [item.tx_id, item]));
  const proofs = new Map(C.state_proofs.map((item) => [item.key, item.proof]));
  return async (url) => {
    const { pathname, searchParams } = new URL(url);
    let match;
    let body = null;
    if ((match = /^\/v1\/blocks\/(\d+)$/.exec(pathname)) && C.blocks[Number(match[1]) - 1]) {
      const item = C.blocks[Number(match[1]) - 1];
      body = { block: item.block, commit: item.commit };
    } else if ((match = /^\/v1\/txs\/([0-9a-f]{64})$/.exec(pathname)) && byId.has(match[1])) {
      const item = byId.get(match[1]);
      body = { height: 1, index: item.index, tx: item.tx, proof: item.proof };
    } else if (pathname === '/v1/state' && proofs.has(searchParams.get('key'))) {
      body = { height: 1, key: searchParams.get('key'), proof: proofs.get(searchParams.get('key')), state_root: C.blocks[0].block.header.state_root, value: null };
    }
    if (body === null) return reply(404, { error: { code: 'not_found', message: 'not found' } });
    const changed = mutate(pathname, clone(body));
    return reply(200, pathname.startsWith('/v1/blocks/') ? wireBlock(changed) : changed);
  };
}

test('api: the client verifies a block, a transaction and a state entry of the Python chain', async () => {
  const genesis = Genesis.decode(GENESIS_BYTES);
  const client = new NodeClient('https://n.example', { genesis, fetch: pythonChain() });
  const block = await client.header(1);
  assert.equal(toHex(block.header.hash), C.blocks[0].block_hash);
  assert.equal(block.txCount, 3);
  assert.deepEqual(block.checks.map((item) => item.ok), [true]);
  for (const item of C.tx_proofs) {
    const found = await client.tx(item.tx_id);
    assert.equal(found.found, true);
    assert.equal(found.height, 1);
    assert.equal(found.index, item.index);
    assert.deepEqual(found.checks.map((entry) => entry.ok), [true, true, true]);
  }
  assert.deepEqual(await client.tx('ee'.repeat(32)), { found: false });
  const image = await client.keyImage(C.election, C.key_image);
  assert.equal(image.recorded, true);
  assert.equal(image.ballotIndex, 0);
  assert.equal(image.checks[0].ok, true);
  const absent = await client.keyImage(C.election, '02' + 'ab'.repeat(32));
  assert.equal(absent.recorded, null);
  assert.equal(absent.checks[0].ok, null);
  const ring = await client.state(STATE_KEYS.ring(C.election, 1));
  assert.deepEqual(ring.value, fixtureRaw('ranked4').rings[1]);
  assert.equal(combine(ring.checks), true);
  await assert.rejects(client.tx('xyz'), (error) => error instanceof ApiError);
  await assert.rejects(client.header(0), (error) => error instanceof ApiError);

  // Without a genesis file the same answers are "not verified".
  const blind = new NodeClient('https://n.example', { fetch: pythonChain() });
  assert.deepEqual((await blind.header(1)).checks.map((item) => item.ok), [null]);
  assert.equal(combine((await blind.tx(C.tx_proofs[0].tx_id)).checks), null);
});

test('api: a lying node is caught: forged commits, proofs, transactions and blocks', async () => {
  const genesis = Genesis.decode(GENESIS_BYTES);
  const client = (mutate) => new NodeClient('https://n.example', { genesis, fetch: pythonChain(mutate) });
  const txId = C.tx_proofs[1].tx_id;

  // A commit without a quorum: the block is not final, so nothing in it is verified.
  const noQuorum = client((path, body) => (path.startsWith('/v1/blocks/') ? { ...body, commit: C.bad_commits_for_block_1[0].commit } : body));
  assert.deepEqual((await noQuorum.header(1)).checks.map((item) => item.ok), [false]);
  assert.equal(combine((await noQuorum.tx(txId)).checks), false);
  assert.equal((await noQuorum.keyImage(C.election, C.key_image)).recorded, null);

  // No commit at all: not verified.
  const noCommit = client((path, body) => (path.startsWith('/v1/blocks/') ? { ...body, commit: null } : body));
  assert.deepEqual((await noCommit.header(1)).checks.map((item) => item.ok), [null]);
  assert.equal(combine((await noCommit.tx(txId)).checks), null);

  // A header with another transaction root, under the real commit: the commit no longer fits.
  const otherRoot = client((path, body) => {
    if (path.startsWith('/v1/blocks/')) body.block.header.tx_root = flip(body.block.header.tx_root);
    return body;
  });
  assert.equal(combine((await otherRoot.tx(txId)).checks), false);

  // A changed inclusion proof, another transaction's bytes, another position.
  const badProof = client((path, body) => (path.startsWith('/v1/txs/') ? { ...body, proof: [flip(body.proof[0]), ...body.proof.slice(1)] } : body));
  const report = await badProof.tx(txId);
  assert.deepEqual(report.checks.map((item) => item.ok), [true, false, true]);
  const otherTx = client((path, body) => (path.startsWith('/v1/txs/') ? { ...body, tx: C.tx_proofs[0].tx, index: 0, proof: C.tx_proofs[0].proof } : body));
  assert.deepEqual((await otherTx.tx(txId)).checks.map((item) => item.ok), [false, true, true]);
  const otherIndex = client((path, body) => (path.startsWith('/v1/txs/') ? { ...body, index: 0 } : body));
  assert.equal((await otherIndex.tx(txId)).checks[1].ok, false);

  // Malformed answers are errors, not "not found".
  await assert.rejects(client((path, body) => (path.startsWith('/v1/txs/') ? { ...body, tx: 'abcd' } : body)).tx(txId), (error) => error instanceof ChainError);
  await assert.rejects(client((path, body) => (path.startsWith('/v1/txs/') ? { ...body, height: 'one' } : body)).tx(txId), (error) => error instanceof ChainError);
  await assert.rejects(client((path, body) => (path.startsWith('/v1/blocks/') ? { ...body, block: { ...body.block, header: { ...body.block.header, height: 2 } } } : body)).header(1), (error) => error instanceof ChainError);
  await assert.rejects(client((path, body) => (path.startsWith('/v1/blocks/') ? { commit: body.commit } : body)).header(1), (error) => error instanceof ChainError);

  // A state proof for another key, or one that does not lead to the root.
  const key = STATE_KEYS.image(C.election, C.key_image);
  const swapped = client((path, body) => (path === '/v1/state' ? { ...body, proof: C.state_proofs[0].proof } : body));
  await assert.rejects(swapped.state(key), (error) => error instanceof ChainError);
  const wrongValue = client((path, body) => (path === '/v1/state' ? { ...body, proof: { ...body.proof, value: toHex(u('7')) } } : body));
  const lied = await wrongValue.keyImage(C.election, C.key_image);
  assert.equal(lied.recorded, null);
  assert.equal(lied.checks[0].ok, false);
});

// -- the ranking and the result (pure logic) -----------------------------------------------------------------

test('ui: the ranking model adds, moves and removes, and never changes a state in place', () => {
  const names = ['Ada', 'Grace', 'Linus'];
  const empty = rank.emptyRanking(3);
  assert.deepEqual(rank.unranked(empty), [0, 1, 2]);
  assert.equal(rank.describeRanking(empty, names), 'No candidate is ranked.');
  let state = rank.add(rank.add(rank.add(empty, 2), 0), 1);
  assert.deepEqual(state.ranked, [2, 0, 1]);
  assert.deepEqual(empty.ranked, []);
  assert.ok(Object.isFrozen(state) && Object.isFrozen(state.ranked));
  assert.deepEqual(rank.unranked(state), []);
  assert.deepEqual(rank.moveUp(state, 1).ranked, [2, 1, 0]);
  assert.deepEqual(rank.moveDown(state, 2).ranked, [0, 2, 1]);
  assert.deepEqual(state.ranked, [2, 0, 1]);
  // Moves that are not possible change nothing (and return the same state).
  assert.equal(rank.moveUp(state, 2), state);
  assert.equal(rank.moveDown(state, 1), state);
  assert.equal(rank.add(state, 0), state);
  assert.equal(rank.add(state, 3), state);
  assert.equal(rank.add(state, -1), state);
  assert.equal(rank.add(state, 1.5), state);
  assert.equal(rank.remove(empty, 0), empty);
  assert.equal(rank.moveUp(empty, 0), empty);
  state = rank.remove(state, 0);
  assert.deepEqual(state.ranked, [2, 1]);
  assert.deepEqual(rank.unranked(state), [0]);
  assert.equal(rank.placeOf(state, 1), 2);
  assert.equal(rank.placeOf(state, 0), 0);
  assert.equal(rank.describeRanking(state, names), 'Your ranking: 1: Linus; 2: Grace. Not ranked: 1.');
  assert.equal(rank.rankingProblem(state, true), null);
  assert.equal(rank.rankingProblem(empty, true), null);
  assert.match(rank.rankingProblem(state, false), /1 candidate is not ranked yet/);
  assert.match(rank.rankingProblem(empty, false), /3 candidates are not ranked yet/);
  assert.equal(rank.rankingProblem(rank.add(state, 0), false), null);
  for (const bad of [1, 65, 2.5, '3']) assert.throws(() => rank.emptyRanking(bad), RangeError);
  assert.throws(() => rank.add(null, 0), TypeError);
  // Every sequence of moves keeps the ranking a list of distinct candidates.
  let walk = rank.emptyRanking(5);
  const moves = [rank.add, rank.moveUp, rank.moveDown, rank.remove];
  for (let i = 0; i < 400; i++) {
    walk = moves[(i * 7 + (i >> 2)) % 4](walk, (i * 3 + (i >> 3)) % 5);
    assert.equal(new Set(walk.ranked).size, walk.ranked.length);
    assert.ok(walk.ranked.every((c) => c >= 0 && c < 5));
    assert.equal(rank.unranked(walk).length + walk.ranked.length, 5);
  }
});

test('ui: the result says who won, whether a Condorcet winner exists and whether instant runoff differs', () => {
  const names = ['Ada', 'Grace', 'Linus'];
  // Grace beats both others head to head; instant runoff picks Ada (the classic centre squeeze).
  const squeeze = { ballots: 100, condorcet_winner: 1, irv_winner: 0, pairwise: [[0, 45, 55], [55, 0, 60], [45, 40, 0]], rule: 'condorcet_irv', tie_broken: false, winner: 1 };
  let summary = summariseResult(squeeze, names);
  assert.equal(summary.ok, true);
  assert.equal(summary.winner, 'Grace');
  assert.equal(summary.condorcet, 'Grace');
  assert.equal(summary.irv, 'Ada');
  assert.equal(summary.irvDiffers, true);
  assert.deepEqual(summary.warnings, []);
  assert.ok(summary.sentences.some((line) => line.includes('Grace beats every other candidate head to head')));
  assert.ok(summary.sentences.includes('Instant runoff would pick someone else: Ada.'));
  assert.equal(summary.table.rows[1].cells[2].count, 60);
  assert.equal(summary.table.rows[1].cells[2].wins, true);
  assert.equal(summary.table.rows[2].cells[1].wins, false);
  assert.equal(summary.table.rows[0].cells[0], null);

  summary = summariseResult({ ...squeeze, irv_winner: 1 }, names);
  assert.equal(summary.irvDiffers, false);
  assert.ok(summary.sentences.includes('Instant runoff picks the same candidate: Grace.'));

  // A cycle: no Condorcet winner.
  const cycle = { ballots: 9, condorcet_winner: null, irv_winner: 2, pairwise: [[0, 6, 3], [3, 0, 6], [6, 3, 0]], rule: 'condorcet_irv', tie_broken: true, winner: 2 };
  summary = summariseResult(cycle, names);
  assert.equal(summary.condorcet, null);
  assert.equal(summary.winner, 'Linus');
  assert.ok(summary.sentences.some((line) => line.includes('there is no Condorcet winner')));
  assert.ok(summary.sentences.some((line) => line.includes('tie was broken')));
  assert.equal(condorcetWinner(cycle.pairwise), null);
  assert.equal(condorcetWinner([[0, 5], [5, 0]]), null); // a tie is not a win

  // Pairwise elections have no instant-runoff winner.
  summary = summariseResult({ ...squeeze, irv_winner: null, rule: 'schulze' }, names);
  assert.equal(summary.irv, null);
  assert.equal(summary.irvDiffers, null);

  // A stated Condorcet winner that contradicts the table is called out.
  summary = summariseResult({ ...squeeze, condorcet_winner: 0 }, names);
  assert.equal(summary.condorcet, 'Grace');
  assert.equal(summary.warnings.length, 1);
  summary = summariseResult({ ...cycle, condorcet_winner: 1 }, names);
  assert.equal(summary.warnings.length, 1);

  for (const bad of [null, undefined, [], 'x', {}, { pairwise: [[0, 1], [1, 0]] }, { pairwise: [[0, 1, 2], [1, 0, 2], [1, 2]] }, { pairwise: [[0, -1, 2], [1, 0, 2], [1, 2, 0]] }, { pairwise: [[0, 1.5, 2], [1, 0, 2], [1, 2, 0]] }]) {
    assert.equal(summariseResult(bad, names).ok, false);
  }
  // Indices that name nobody are "none", not a crash or another candidate.
  summary = summariseResult({ ...squeeze, winner: 7, irv_winner: -1 }, names);
  assert.equal(summary.winner, null);
  assert.equal(summary.irv, null);
});

test('ui: times are shown in UTC and receipts survive their file', () => {
  assert.equal(formatTime(0), '1970-01-01 00:00:00 UTC');
  assert.equal(formatTime(1797465600000), '2026-12-17 00:00:00 UTC'); // checked with Python's datetime
  for (const bad of [-1, 1.5, '0', null, 9e15]) assert.equal(formatTime(bad), 'unknown time');
  const receipt = { electionId: 'ab'.repeat(32), txId: 'cd'.repeat(32), keyImage: '02' + 'ef'.repeat(32) };
  assert.deepEqual(decodeReceipt(encodeReceipt(receipt)), receipt);
  for (const bad of ['', 'x', '{}', 'null', '[]', encodeReceipt(receipt).replace('"version":1', '"version":2'), encodeReceipt({ ...receipt, txId: 'zz' })]) {
    assert.throws(() => decodeReceipt(bad), (error) => error instanceof FlowError);
  }
  assert.equal(explain(new FlowError('plain words')), 'plain words');
  assert.equal(explain(new TypeError('x is undefined at secret.js:1')), 'Something went wrong in this page. Nothing was sent.');
  assert.equal(checkWord(true), 'verified');
  assert.equal(checkWord(false), 'FAILED');
  assert.equal(checkWord(null), 'not verified');
  assert.equal(combine([check('a', true), check('b', null)]), null);
  assert.equal(combine([check('a', true), check('b', null), check('c', false)]), false);
  assert.equal(combine([check('a', true)]), true);
});

// -- a small node, for the whole flow ---------------------------------------------------------------------

const subtle = globalThis.crypto.subtle;

/** A node of a four-validator chain with one election from the vectors.  `evil` switches on one lie. */
class FakeNode {
  static async create(fixtureName, evil = null) {
    const node = new FakeNode();
    node.evil = evil;
    node.requests = [];
    const pairs = [];
    for (let i = 0; i < 5; i++) {
      const pair = await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
      pairs.push({ privateKey: pair.privateKey, publicHex: toHex(new Uint8Array(await subtle.exportKey('raw', pair.publicKey))) });
    }
    node.outsider = pairs.pop();
    node.validators = pairs.sort((a, b) => (a.publicHex < b.publicHex ? -1 : 1));
    node.validatorsObj = node.validators.map((v, i) => ({ name: `v${i}`, power: 1, public_key: v.publicHex }));
    node.genesisBytes = canonicalBytes({
      admins: [node.outsider.publicHex],
      chain_id: 'vectors-chain',
      genesis_time_ms: 1,
      params: { block_interval_ms: 2000, max_block_bytes: 4194304, max_clock_drift_ms: 10000, max_tx_bytes: 262144, max_txs_per_block: 2000 },
      validators: node.validatorsObj,
    });
    const raw = fixtureRaw(fixtureName);
    node.raw = raw;
    node.config = ElectionConfig.fromObj(raw.config);
    node.id = raw.election_id;
    node.electionKey = Point.fromHex(raw.election_key);
    node.rings = assignRings(node.config.electionId, raw.roll.map((hex) => Point.fromHex(hex)), node.config.ringSize);
    node.state = new Map([[`election/${node.id}/key`, { election_key: raw.election_key, verification_keys: [raw.election_key] }]]);
    node.rings.forEach((ring, i) => node.state.set(STATE_KEYS.ring(node.id, i), ring.map((key) => key.toHex())));
    node.blocks = [];
    node.txs = new Map();
    node.ballots = [];
    node.result = null;
    await node.addBlock([]);
    return node;
  }

  #leaves() {
    const keys = Array.from(this.state.keys()).sort();
    return { keys, leaves: keys.map((key) => concatBytes(u('['), canonicalBytes(key), u(','), canonicalBytes(this.state.get(key)), u(']'))) };
  }

  stateProof(key) {
    const { keys, leaves } = this.#leaves();
    const index = keys.indexOf(key);
    if (index < 0) return null;
    return { index, key, path: merkleProof(leaves, index).map(toHex), size: keys.length, value: toHex(canonicalBytes(this.state.get(key))) };
  }

  /** A commit for `header`, really signed by `signers` for `round`. */
  async commitFor(header, signers = this.validators.slice(1), round = 0) {
    const hash = hashObj('medivote/block/header', header);
    const digest = taggedHash('medivote/sig/consensus/vote', precommitSignBytes('vectors-chain', header.height, round, hash));
    const signatures = [];
    for (const signer of signers) {
      signatures.push({ signature: toHex(new Uint8Array(await subtle.sign({ name: 'Ed25519' }, signer.privateKey, digest))), validator: signer.publicHex });
    }
    return { block_hash: toHex(hash), height: header.height, round, signatures };
  }

  async addBlock(txs) {
    const height = this.blocks.length + 1;
    const header = {
      chain_id: 'vectors-chain',
      height,
      last_commit_hash: '00'.repeat(32),
      prev_hash: height === 1 ? '11'.repeat(32) : this.blocks[height - 2].hashHex,
      proposer: this.validators[0].publicHex,
      state_root: toHex(merkleRoot(this.#leaves().leaves)),
      // Inside the voting period of the fixture elections (they open at 1000 and close at 2000):
      // a real chain's blocks are, whenever its node says an election is open.
      time_ms: this.blockTimeMs ?? 1000 + 2 * height,
      tx_root: toHex(merkleRoot(txs.map((tx) => tx.encode()))),
      validators_hash: toHex(hashObj('medivote/validators', this.validatorsObj)),
    };
    const hash = hashObj('medivote/block/header', header);
    const signers = this.evil === 'no-quorum' ? this.validators.slice(0, 2) : this.evil === 'outsider' ? [this.outsider] : this.validators.slice(1);
    const commit = await this.commitFor(header, signers);
    this.blocks.push({ header, hashHex: toHex(hash), txs, commit });
    txs.forEach((tx, index) => this.txs.set(toHex(tx.txId), { height, index }));
  }

  async #submit(body) {
    const tx = Tx.decode(fromHex(body.tx));
    const fail = (message) => reply(400, { error: { code: 'invalid_tx', message } });
    if (tx.isSigned || tx.type !== 'ballot_cast' || Object.keys(tx.payload).sort().join() !== 'ballot,election_id') return fail('not a ballot transaction');
    if (tx.payload.election_id !== this.id) return fail('unknown election');
    const obj = JSON.parse(JSON.stringify(tx.payload.ballot));
    const pairwise = this.config.ballotMode === 'pairwise';
    const ballot = pairwise ? PairwiseBallot.fromObj(obj, this.config) : RankedBallot.fromObj(obj, this.config);
    const ring = this.rings[ballot.ringIndex];
    const valid = ring && (pairwise ? verifyPairwiseBallot : verifyRankedBallot)(this.config, this.electionKey, ring, ballot);
    if (!valid) return fail('the ballot does not verify');
    const imageKey = STATE_KEYS.image(this.id, ballot.keyImage.toHex());
    if (this.state.has(imageKey)) return fail('this key has already voted');
    this.state.set(imageKey, this.ballots.length);
    this.ballots.push(ballot);
    await this.addBlock([unsignedTx('vectors-chain', 'note', { n: this.blocks.length }), tx, unsignedTx('vectors-chain', 'note', { m: 1 })]);
    if (this.evil === 'wrong-ids') return reply(200, { tx_id: '00'.repeat(32), content_id: toHex(tx.contentId) });
    return reply(200, { tx_id: toHex(tx.txId), content_id: toHex(tx.contentId) });
  }

  fetch = async (url, init = {}) => {
    const { pathname, searchParams } = new URL(url);
    this.requests.push({ url, method: init.method, body: init.body ?? null });
    const notFound = reply(404, { error: { code: 'not_found', message: 'not found' } });
    let match;
    if (pathname === '/v1/status') return reply(200, { chain_id: this.evil === 'other-chain' ? 'another-chain' : 'vectors-chain', height: this.blocks.length });
    if (pathname === '/v1/txs' && init.method === 'POST') return this.#submit(JSON.parse(init.body));
    if ((match = /^\/v1\/blocks\/(\d+)$/.exec(pathname))) {
      const block = this.blocks[Number(match[1]) - 1];
      if (!block) return notFound;
      return reply(200, wireBlock({ block: { header: block.header, last_commit: null, txs: block.txs.map((tx) => tx.toObj()) }, commit: block.commit }));
    }
    if ((match = /^\/v1\/txs\/([0-9a-f]{64})$/.exec(pathname))) {
      const where = this.txs.get(match[1]);
      if (!where || this.evil === 'drops-ballots') return notFound;
      const block = this.blocks[where.height - 1];
      const leaves = block.txs.map((tx) => tx.encode());
      const proof = merkleProof(leaves, where.index).map(toHex);
      if (this.evil === 'bad-inclusion') proof[0] = flip(proof[0]);
      return reply(200, { height: where.height, index: where.index, tx: block.txs[where.index].toHex(), proof });
    }
    if (pathname === '/v1/state') {
      if (this.evil === 'no-state') return notFound; // a node that refuses to prove anything
      const key = searchParams.get('key');
      // What medivote/node/rpc.py answers; `proof` and `value` are null for a key the state does not have.
      const proof = this.stateProof(key);
      const value = this.state.has(key) ? this.state.get(key) : null;
      return reply(200, { height: this.blocks.length, key, proof, state_root: this.blocks[this.blocks.length - 1].header.state_root, value });
    }
    if (pathname === `/v1/elections/${this.id}`) {
      let config = this.raw.config;
      if (this.evil === 'other-definition') config = { ...config, candidates: [...config.candidates].reverse() };
      const otherKey = Point.fromHex(this.raw.election_key).add(Point.fromHex(this.raw.roll[0])).toHex();
      // The view of medivote/election/queries.py `summary`, in the envelope every election route uses.
      return reply(200, {
        height: this.blocks.length,
        data: {
          config,
          election_id: this.id,
          status: this.status !== undefined ? this.status : this.result ? 'tallied' : 'open',
          election_key: this.evil === 'other-key' ? otherKey : this.evil === 'no-key' ? null : this.raw.election_key,
          ring_sizes: this.rings.map((ring) => ring.length),
          ballot_count: this.ballots.length,
          roll_count: this.raw.roll.length,
          roll_sealed: true,
          result: this.result,
        },
      });
    }
    if ((match = new RegExp(`^/v1/elections/${this.id}/rings/(\\d+)$`).exec(pathname))) {
      const ring = this.rings[Number(match[1])];
      if (!ring) return notFound;
      const keys = ring.map((key) => key.toHex());
      // A ring in which every other member is the node's own key would unmask the voter.
      if (this.evil === 'other-ring') keys[keys.length - 1] = Point.fromHex(keys[keys.length - 1]).add(Point.fromHex(keys[0])).toHex();
      return reply(200, { height: this.blocks.length, data: { election_id: this.id, index: Number(match[1]), members: keys } });
    }
    if (pathname === `/v1/elections/${this.id}/explanation`) {
      // medivote/node/routes.py: the explanation once there is a result, the 404 `no_result` before.
      if (this.explanation === undefined) return reply(404, { error: { code: 'no_result', message: 'the election has no result (yet)' } });
      return reply(200, { height: this.blocks.length, data: this.explanation });
    }
    if (pathname === `/v1/elections/${this.id}/result`) {
      return reply(200, {
        height: this.blocks.length,
        data: { closed_height: null, election_id: this.id, failure: null, finished_height: null, result: this.result, status: this.result ? 'tallied' : 'open' },
      });
    }
    return notFound;
  };
}

test('api: commit rules that only show when the signatures themselves are good', async () => {
  const node = await FakeNode.create('ranked4');
  const genesis = Genesis.decode(node.genesisBytes);
  const good = node.blocks[0].header;
  const verdict = async (headerObj, commit) => verifyCommit(typeof commit.round === 'number' && commit.block_hash ? decodeCommit(commit) : commit, Header.fromObj(headerObj), genesis);
  assert.equal(await verdict(good, await node.commitFor(good)), true);
  assert.equal(await verdict(good, await node.commitFor(good, node.validators)), true);
  assert.equal(await verdict(good, await node.commitFor(good, node.validators.slice(0, 3), 7)), true);
  // Two of four equal validators are not a quorum; three are.
  assert.equal(genesis.quorumPower, 3);
  assert.equal(await verdict(good, await node.commitFor(good, node.validators.slice(0, 2))), false);
  // Real signatures of a quorum over a block that names another validator set, or another chain.
  const otherSet = { ...good, validators_hash: flip(good.validators_hash) };
  assert.equal(await verdict(otherSet, await node.commitFor(otherSet)), false);
  const otherChain = { ...good, chain_id: 'another-chain' };
  assert.equal(await verdict(otherChain, await node.commitFor(otherChain)), false);
  // Real signatures for a round no honest node can reach.
  const farRound = await node.commitFor(good, node.validators, 2 ** 31);
  assert.equal(await verdict(good, { ...decodeCommit({ ...farRound, round: 0 }), round: 2 ** 31 }), false);
  // A real signature of somebody who is not a validator adds nothing, and spoils the commit.
  const withOutsider = await node.commitFor(good, [...node.validators, node.outsider].sort((a, b) => (a.publicHex < b.publicHex ? -1 : 1)));
  assert.equal(await verdict(good, withOutsider), false);
  // The same three signatures in another order.
  const unsorted = await node.commitFor(good, [node.validators[2], node.validators[1], node.validators[3]]);
  assert.equal(await verdict(good, unsorted), false);
  // Entries that are not entries: refused, never an exception.
  const decoded = decodeCommit(await node.commitFor(good));
  for (const entry of [null, undefined, 7, {}, { validator: 'x', signature: 'y' }, { validator: decoded.signatures[0].validator }, { validator: new Uint8Array(31), signature: decoded.signatures[0].signature }, { validator: decoded.signatures[0].validator, signature: new Uint8Array(63) }]) {
    assert.equal(await verifyCommit({ ...decoded, signatures: [entry, ...decoded.signatures] }, Header.fromObj(good), genesis), false);
  }
});

test('api: malformed answers about an election are errors, not data', async () => {
  const node = await FakeNode.create('ranked4');
  const genesis = Genesis.decode(node.genesisBytes);
  const withAnswer = (mutate) =>
    new NodeClient('https://node.example', {
      genesis,
      fetch: async (url, init) => {
        const response = await node.fetch(url, init);
        const body = JSON.parse(await response.text());
        const isView = new URL(url).pathname.startsWith('/v1/elections/') && body.data !== undefined;
        return reply(response.status, isView ? { ...body, data: mutate(body.data) } : body);
      },
    });
  const good = withAnswer((body) => body);
  const election = await good.election(node.id);
  assert.equal(combine(election.checks), true);
  const sizes = node.rings.map((ring) => ring.length);
  assert.ok(sizes.length === 2 && sizes[0] >= 2);
  assert.deepEqual(election.ringSizes, sizes);
  assert.equal(election.status, 'open');
  assert.equal(election.ballotCount, 0);
  assert.equal((await good.ring(node.id, 1, sizes[1])).keys.length, sizes[1]);
  const chainError = (promise, message) => assert.rejects(promise, (error) => error instanceof ChainError && (message === undefined || error.message === message));
  const apiError = (promise) => assert.rejects(promise, (error) => error instanceof ApiError);

  await chainError(withAnswer((body) => ({ ...body, config: null })).election(node.id));
  await chainError(withAnswer((body) => ({ ...body, config: { ...body.config, candidates: ['only one'] } })).election(node.id));
  await chainError(withAnswer((body) => ({ ...body, config: { ...body.config, extra: 1 } })).election(node.id));
  const badPoints = [7, '', '00', node.raw.election_key.toUpperCase(), node.raw.election_key.slice(2), '02' + 'ff'.repeat(32), '04' + node.raw.election_key.slice(2), [node.raw.election_key]];
  for (const key of badPoints) {
    await chainError(withAnswer((body) => ({ ...body, election_key: key })).election(node.id), 'the node sent a malformed election key');
  }
  for (const sizes of ['x', [1], [5, 1025], [5, '6'], [5.5], { 0: 5 }]) {
    await chainError(withAnswer((body) => ({ ...body, ring_sizes: sizes })).election(node.id), 'the node sent malformed ring sizes');
  }
  // No key yet (the trustees have not finished): not an error, and nothing to verify.
  const early = await withAnswer((body) => ({ ...body, election_key: null, ring_sizes: undefined })).election(node.id);
  assert.equal(early.electionKey, null);
  assert.deepEqual(early.ringSizes, []);
  // Fields the node only asserts are kept small and typed.
  const loose = await withAnswer((body) => ({ ...body, status: 's'.repeat(500), ballot_count: -4, result: 'none' })).election(node.id);
  assert.equal(loose.status.length, 32);
  assert.equal(loose.ballotCount, null);
  assert.equal(loose.result, null);

  for (const keys of ['x', [], [node.raw.roll[0]], Array(1025).fill(node.raw.roll[0])]) {
    await chainError(withAnswer((body) => ({ ...body, members: keys })).ring(node.id, 0), 'the node sent a malformed ring');
  }
  await chainError(good.ring(node.id, 0, sizes[0] + 1), 'the ring has another size than the node announced');
  for (const key of badPoints) {
    await chainError(withAnswer((body) => ({ ...body, members: [key, ...body.members.slice(1)] })).ring(node.id, 0), 'the node sent a malformed ring key');
  }
  // A ring with the right number of keys, one of them swapped: decoded, and then caught by the state proof.
  const swapped = await withAnswer((body) => ({ ...body, members: [body.members[1], body.members[0], ...body.members.slice(2)] })).ring(node.id, 0);
  assert.equal(swapped.checks[0].ok, false);
  await chainError(good.rings(node.id, [sizes[0], sizes[1] + 1]), 'the ring has another size than the node announced');

  for (const index of [-1, 1.5, '0', null, 2 ** 40]) await apiError(good.ring(node.id, index));
  for (const id of ['', 'xyz', node.id.toUpperCase(), node.id + '00', null]) {
    await apiError(good.election(id));
    await apiError(good.ring(id, 0));
    await apiError(good.keyImage(id, C.key_image));
  }
  for (const image of ['', 'xyz', C.key_image.toUpperCase(), '04' + C.key_image.slice(2), C.key_image.slice(2), null]) await apiError(good.keyImage(node.id, image));
  for (const notTx of [null, {}, 'aa', { txId: new Uint8Array(32), contentId: new Uint8Array(32), toHex: () => 'aa' }]) await apiError(good.submitTx(notTx));
  assert.equal(node.requests.filter((r) => r.method === 'POST').length, 0);
});

async function sessionFor(node, voter) {
  const session = new VotingSession({ fetch: node.fetch });
  session.loadGenesis(node.genesisBytes);
  await session.connect('https://node.example');
  if (voter !== undefined) {
    const file = await new VoterKey(scalarFromHex(node.raw.voter_secrets[voter])).encrypt(PASSWORD, SMALL);
    await session.loadKey(file, PASSWORD);
  }
  return session;
}

test('flow: load, rank, review, cast and check a ranked ballot; everything is verified', async () => {
  const node = await FakeNode.create('ranked5_truncation');
  const session = await sessionFor(node, 2);
  const summary = await session.loadElection(node.id.toUpperCase() + ' ');
  assert.equal(summary.title, node.config.title);
  assert.deepEqual(summary.candidates, node.raw.config.candidates);
  assert.equal(summary.allowTruncation, true);
  assert.equal(summary.canVote, true);
  assert.equal(summary.voters, 9);
  assert.equal(summary.opens, '1970-01-01 00:00:01 UTC');
  // Verified: the definition, the chain, the election key, the rings.  Not verified: the node's own words.
  assert.deepEqual(summary.checks.map((item) => item.ok), [true, true, true, true, null]);
  const eligible = session.eligibility();
  assert.equal(eligible.onRoll, true);
  assert.equal(eligible.ringSize, node.rings[eligible.ringIndex].length);
  const entry = RollEntry.fromObj(JSON.parse(session.registrationLine()));
  assert.ok(verifyPossession(entry.public, entry.proof, node.config.electionId));

  await assert.rejects(session.cast(), (error) => error instanceof FlowError);
  const preview = await session.prepare([3, 1]);
  assert.deepEqual(preview.rankingNames, [node.raw.config.candidates[3], node.raw.config.candidates[1]]);
  assert.equal(preview.unrankedNames.length, 3);
  assert.equal(preview.blank, false);
  assert.equal(preview.txType, 'ballot_cast');
  assert.deepEqual(preview.unverified, []);
  assert.equal(preview.keyImage, new VoterKey(scalarFromHex(node.raw.voter_secrets[2])).keyImage(node.config.electionId).toHex());
  assert.equal(node.requests.filter((r) => r.method === 'POST').length, 0, 'reviewing sends nothing');

  const receipt = await session.cast();
  assert.deepEqual(receipt, { electionId: node.id, txId: preview.txId, keyImage: preview.keyImage });
  assert.equal(node.ballots.length, 1);
  // What the node received opens, with the election's secret key, to exactly this ranking.
  const ballot = node.ballots[0];
  const opened = await kem.openBox(scalarFromHex(node.raw.election_secret), ballot.box, ballotContext(node.config.electionId, ballot.keyImage));
  assert.deepEqual(decodeRanking(opened, node.config), [3, 1]);
  await assert.rejects(session.cast(), (error) => error instanceof FlowError, 'a prepared ballot is sent once');

  const report = await session.checkReceipt(receipt);
  assert.equal(report.found, true);
  assert.equal(report.summary, 'verified');
  assert.equal(report.height, 2);
  assert.equal(report.time, '1970-01-01 00:00:01 UTC'); // block 2 of the fake chain, at 1004 ms
  assert.ok(report.checks.length >= 4 && report.checks.every((item) => item.ok === true));

  // The same key cannot vote twice: the node refuses, and the page says why.
  await session.prepare([0, 1, 2, 3, 4]);
  await assert.rejects(session.cast(), (error) => error instanceof ApiError && error.message === 'this key has already voted');
  assert.equal(node.ballots.length, 1);

  // A receipt for a transaction the node does not know, and one that names another ballot.
  assert.equal((await session.checkReceipt({ ...receipt, txId: 'ee'.repeat(32) })).summary, 'not found');
  const other = await session.checkReceipt({ ...receipt, keyImage: '02' + 'ab'.repeat(32) });
  assert.equal(other.summary, 'FAILED');
  assert.equal(other.checks[0].ok, false);
  const note = toHex(node.blocks[1].txs[0].txId);
  assert.equal((await session.checkReceipt({ ...receipt, txId: note })).summary, 'FAILED');
  await assert.rejects(session.checkReceipt({ txId: 'x' }), (error) => error instanceof FlowError);

  // The secret key appears in nothing that was sent.
  const secretHex = node.raw.voter_secrets[2];
  const sent = JSON.stringify(node.requests);
  assert.ok(!sent.includes(secretHex) && !sent.includes(BigInt('0x' + secretHex).toString()));
  assert.ok(!sent.includes(PASSWORD));
  assert.ok(!JSON.stringify(session).includes(secretHex));
  session.forgetKey();
  assert.equal(session.hasKey, false);
  await assert.rejects(session.prepare([0]), (error) => error instanceof FlowError);
});

test('flow: a pairwise ballot, a blank ballot and rankings the election does not allow', async () => {
  const node = await FakeNode.create('pairwise3');
  const session = await sessionFor(node, 4);
  const summary = await session.loadElection(node.id);
  assert.equal(summary.mode, 'pairwise');
  assert.equal(summary.allowTruncation, false);
  await assert.rejects(session.prepare([1, 0]), (error) => explain(error).startsWith("Not allowed by the election's rules"));
  await assert.rejects(session.prepare([1, 1, 0]), (error) => explain(error).startsWith("Not allowed by the election's rules"));
  const preview = await session.prepare([1, 2, 0]);
  assert.equal(preview.mode, 'pairwise');
  const receipt = await session.cast();
  const bits = node.ballots[0].ciphertexts.map((ct) => Number(decrypt(scalarFromHex(node.raw.election_secret), ct, 1n)));
  assert.deepEqual(bits, Array.from(rankingBits([1, 2, 0], 3)));
  assert.equal((await session.checkReceipt(receipt)).summary, 'verified');

  const ranked = await FakeNode.create('ranked5_truncation');
  const blank = await sessionFor(ranked, 8);
  await blank.loadElection(ranked.id);
  const blankPreview = await blank.prepare([]);
  assert.equal(blankPreview.blank, true);
  assert.equal(blankPreview.unrankedNames.length, 5);
  await blank.cast();
  const ballot = ranked.ballots[0];
  const opened = await kem.openBox(scalarFromHex(ranked.raw.election_secret), ballot.box, ballotContext(ranked.config.electionId, ballot.keyImage));
  assert.deepEqual(decodeRanking(opened, ranked.config), []);
});

test('flow: keys made in the page, passwords, and keys that are not on the roll', async () => {
  const node = await FakeNode.create('ranked4');
  const session = await sessionFor(node);
  await assert.rejects(async () => session.registrationLine(), (error) => error instanceof FlowError);
  await session.loadElection(node.id);
  assert.equal(session.hasKey, false);
  await assert.rejects(async () => session.eligibility(), (error) => error instanceof FlowError);
  await assert.rejects(session.exportKey(PASSWORD, PASSWORD), (error) => error instanceof FlowError);
  const made = session.createKey();
  assert.equal(session.hasKey, true);
  await assert.rejects(session.exportKey('short', 'short', SMALL), (error) => error instanceof FlowError && /at least 10 characters/.test(error.message));
  await assert.rejects(session.exportKey(PASSWORD, PASSWORD + '!', SMALL), (error) => error instanceof FlowError && /not the same/.test(error.message));
  const file = await session.exportKey(PASSWORD, PASSWORD, SMALL);
  assert.equal((await VoterKey.decrypt(file, PASSWORD)).publicHex, made.publicHex);
  assert.ok(!text(file).includes('secret'));
  const entry = RollEntry.fromObj(JSON.parse(session.registrationLine()));
  assert.equal(entry.public.toHex(), made.publicHex);
  assert.ok(verifyPossession(entry.public, entry.proof, node.config.electionId));
  // A fresh key is not on the roll: nothing can be cast with it, and nothing is sent.
  assert.deepEqual(session.eligibility(), { onRoll: false, reason: 'This key is not on the voter roll of this election.' });
  await assert.rejects(session.prepare([0, 1, 2, 3]), (error) => error instanceof FlowError && /not on the voter roll/.test(error.message));
  assert.equal(node.requests.filter((r) => r.method === 'POST').length, 0);

  const other = new VotingSession({ fetch: node.fetch });
  await assert.rejects(other.connect('https://node.example'), (error) => error instanceof FlowError);
  assert.throws(() => other.loadGenesis(u('{}')), (error) => error instanceof FlowError);
  other.loadGenesis(node.genesisBytes);
  await assert.rejects(other.loadElection(node.id), (error) => error instanceof FlowError);
  await assert.rejects(other.connect('node.example'), (error) => error instanceof ApiError);
  await other.connect('https://node.example');
  await assert.rejects(other.loadElection('1234'), (error) => error instanceof FlowError);
  await assert.rejects(other.loadElection('ab'.repeat(32)), (error) => error instanceof ApiError);
  await assert.rejects(other.loadKey(file, 'wrong password!'), (error) => error instanceof FlowError && /could not be opened/.test(error.message));
  await assert.rejects(other.loadKey(u('junk'), PASSWORD), (error) => error instanceof FlowError);
  assert.equal(other.hasKey, false);
});

test('flow: nothing is sent when the election has no key yet or the ballot built here is wrong', async () => {
  // The roll is sealed but the trustees have not published the election key.
  const early = await FakeNode.create('ranked4', 'no-key');
  const waiting = await sessionFor(early, 0);
  const summary = await waiting.loadElection(early.id);
  assert.equal(summary.canVote, false);
  await assert.rejects(waiting.prepare([0, 1, 2, 3]), (error) => error instanceof FlowError && error.message === 'This election is not ready for voting.');
  assert.equal(early.requests.filter((r) => r.method === 'POST').length, 0);

  // A signer that produces a ballot which does not verify (a bug, or a damaged page): caught before review.
  const node = await FakeNode.create('ranked4');
  const session = await sessionFor(node, 0);
  await session.loadElection(node.id);
  const original = VoterKey.prototype.castBallot;
  VoterKey.prototype.castBallot = async function castWrong(config, electionKey, rings, ranking) {
    const obj = (await original.call(this, config, electionKey, rings, ranking)).toObj();
    return RankedBallot.fromObj({ ...obj, ring_index: 1 - obj.ring_index }, config);
  };
  try {
    await assert.rejects(session.prepare([0, 1, 2, 3]), (error) => error instanceof FlowError && error.message === 'The ballot built here does not verify. Nothing was sent.');
    await assert.rejects(session.cast(), (error) => error instanceof FlowError && error.message === 'Review your ballot first.');
  } finally {
    VoterKey.prototype.castBallot = original;
  }
  assert.equal(node.requests.filter((r) => r.method === 'POST').length, 0);
  await session.prepare([0, 1, 2, 3]);
  await session.cast();
  assert.equal(node.ballots.length, 1);

  // A receipt cannot be checked before a node is chosen.
  const fresh = new VotingSession({ fetch: node.fetch });
  await assert.rejects(fresh.checkReceipt({ electionId: node.id, txId: 'ab'.repeat(32), keyImage: C.key_image }), (error) => error instanceof FlowError && error.message === 'Connect to a node first.');
});

test('flow: a node that lies about the election is refused before anything is cast', async () => {
  for (const evil of ['other-definition', 'other-key', 'other-ring', 'no-quorum', 'outsider']) {
    const node = await FakeNode.create('ranked4', evil);
    const session = await sessionFor(node, 0);
    await assert.rejects(session.loadElection(node.id), (error) => error instanceof FlowError && /Check failed/.test(error.message), evil);
    await assert.rejects(session.prepare([0, 1, 2, 3]), (error) => error instanceof FlowError, evil);
    assert.equal(node.requests.filter((r) => r.method === 'POST').length, 0, evil);
  }
  const wrongChain = await FakeNode.create('ranked4', 'other-chain');
  const session = new VotingSession({ fetch: wrongChain.fetch });
  session.loadGenesis(wrongChain.genesisBytes);
  await assert.rejects(session.connect('https://node.example'), (error) => error instanceof FlowError && /another-chain/.test(error.message));
  // A genesis file of another chain: the real node's blocks are not signed by its validators.
  const node = await FakeNode.create('ranked4');
  const other = new VotingSession({ fetch: node.fetch });
  other.loadGenesis(GENESIS_BYTES);
  await other.connect('https://node.example');
  await assert.rejects(other.loadElection(node.id), (error) => error instanceof FlowError && /Check failed/.test(error.message));
});

test('flow: what cannot be verified is said, and a false or missing inclusion is not called verified', async () => {
  // A node without state proofs: the election key and the rings are its word alone, so no ballot
  // is built (that node could read the ranking with a key of its own, or name the voter with a ring
  // of its own).  Only a caller that says so in so many words gets one, with what was taken on trust.
  const node = await FakeNode.create('ranked4', 'no-state');
  const session = await sessionFor(node, 1);
  const summary = await session.loadElection(node.id);
  assert.deepEqual(summary.checks.map((item) => item.ok), [true, true, null, null, null]);
  await assert.rejects(
    session.prepare([3, 2, 1, 0]),
    (error) => error instanceof FlowError && /^Your ballot was not built, and nothing was sent\. This page could not verify: the election key .*; all 2 rings /.test(error.message),
  );
  await assert.rejects(session.prepare([3, 2, 1, 0], { acceptUnverified: 'yes' }), FlowError);
  await assert.rejects(session.cast(), (error) => error instanceof FlowError && /Review your ballot first/.test(error.message));
  assert.equal(node.requests.filter((r) => r.method === 'POST').length, 0);
  assert.equal(node.ballots.length, 0);
  const preview = await session.prepare([3, 2, 1, 0], { acceptUnverified: true });
  assert.equal(preview.unverified.length, 2);
  assert.ok(preview.unverified.every((item) => item.ok === null));
  const receipt = await session.cast();
  const report = await session.checkReceipt(receipt);
  assert.equal(report.summary, 'not verified');
  assert.equal(report.checks.filter((item) => item.ok === null).length, 1);
  assert.ok(report.checks.filter((item) => item.ok !== null).every((item) => item.ok === true));

  const liar = await FakeNode.create('ranked4', 'bad-inclusion');
  const second = await sessionFor(liar, 1);
  await second.loadElection(liar.id);
  await second.prepare([3, 2, 1, 0]);
  assert.equal((await second.checkReceipt(await second.cast())).summary, 'FAILED');

  const dropper = await FakeNode.create('ranked4', 'drops-ballots');
  const third = await sessionFor(dropper, 1);
  await third.loadElection(dropper.id);
  await third.prepare([3, 2, 1, 0]);
  assert.equal((await third.checkReceipt(await third.cast())).summary, 'not found');

  const mislabel = await FakeNode.create('ranked4', 'wrong-ids');
  const fourth = await sessionFor(mislabel, 1);
  await fourth.loadElection(mislabel.id);
  await fourth.prepare([3, 2, 1, 0]);
  await assert.rejects(fourth.cast(), (error) => error instanceof ApiError && /another transaction/.test(error.message));
});

// -- the page ------------------------------------------------------------------------------------------------

const HTML = readFileSync(join(web, 'index.html'), 'utf8');
const CSS = readFileSync(join(web, 'style.css'), 'utf8');
const APP = readFileSync(join(web, 'app.mjs'), 'utf8');
const PAGE_SCRIPTS = new Map([
  ['app.mjs', APP],
  ...readdirSync(join(web, 'ui')).map((name) => [`ui/${name}`, readFileSync(join(web, 'ui', name), 'utf8')]),
]);
const MODULES = new Map(readdirSync(join(web, 'js', 'medivote')).map((name) => [name, readFileSync(join(web, 'js', 'medivote', name), 'utf8')]));
const HTML_NO_COMMENTS = HTML.replace(/<!--[\s\S]*?-->/g, '');
const withoutComments = (source) => source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/.*$/gm, '$1');

test('page: a strict Content-Security-Policy, no inline code and nothing from elsewhere', () => {
  const policy = /<meta http-equiv="Content-Security-Policy" content="([^"]*)">/.exec(HTML)?.[1];
  assert.ok(policy, 'a CSP meta tag');
  const directives = new Map(policy.split(';').map((part) => part.trim().split(/\s+/)).map(([name, ...values]) => [name, values]));
  assert.deepEqual(directives.get('default-src'), ["'none'"]);
  assert.deepEqual(directives.get('script-src'), ["'self'"]);
  assert.deepEqual(directives.get('style-src'), ["'self'"]);
  assert.deepEqual(directives.get('connect-src'), ["'self'"]);
  assert.deepEqual(directives.get('base-uri'), ["'none'"]);
  assert.deepEqual(directives.get('form-action'), ["'none'"]);
  assert.deepEqual(directives.get('object-src'), ["'none'"]);
  assert.ok(!/unsafe-inline|unsafe-eval|\*|data:|blob:|https?:/.test(policy), 'no wildcard, no unsafe keyword, no scheme source');
  // The policy comes before anything that loads.
  assert.ok(HTML.indexOf('Content-Security-Policy') < HTML.indexOf('<link') && HTML.indexOf('<link') < HTML.indexOf('<script'));

  // One external script (a module of this origin), one stylesheet; no inline script, style or handler.
  assert.deepEqual(HTML_NO_COMMENTS.match(/<script[^>]*>/g), ['<script type="module" src="app.mjs">']);
  assert.ok(/<script type="module" src="app\.mjs"><\/script>/.test(HTML));
  assert.deepEqual(HTML_NO_COMMENTS.match(/<link[^>]*>/g), ['<link rel="stylesheet" href="style.css">']);
  assert.ok(!/<style/i.test(HTML_NO_COMMENTS));
  assert.ok(!/\sstyle\s*=/i.test(HTML_NO_COMMENTS));
  assert.ok(!/\son[a-z]+\s*=/i.test(HTML_NO_COMMENTS));
  assert.ok(!/<(iframe|object|embed|img|video|audio|form|base)\b/i.test(HTML_NO_COMMENTS));
  // No address of another site anywhere in what the browser loads (the node's address is typed by the voter).
  const urls = /(?:https?:)?\/\/[a-z0-9]/i;
  const allowedExamples = /https:\/\/node\.example(:8443)?|https:\/\/node\.\.\./g;
  assert.ok(!urls.test(HTML_NO_COMMENTS.replace(allowedExamples, '')), 'index.html');
  assert.ok(!urls.test(CSS) && !/@import|url\(/i.test(CSS), 'style.css');
  for (const [name, source] of PAGE_SCRIPTS) assert.ok(!urls.test(withoutComments(source).replace(allowedExamples, '')), name);
  for (const [name, source] of MODULES) assert.ok(!urls.test(withoutComments(source).replace(allowedExamples, '')), name);
  // Imports stay inside web/.
  for (const [name, source] of PAGE_SCRIPTS) {
    for (const [, specifier] of source.matchAll(/from '([^']+)'/g)) assert.ok(/^\.\.?\/[\w./-]+\.mjs$/.test(specifier) && !specifier.includes('tests'), `${name}: ${specifier}`);
  }
});

test('page: no HTML from strings, no storage, no secret leaves through the code that runs in the page', () => {
  const forbidden = [
    /innerHTML/, /outerHTML/, /insertAdjacentHTML/, /document\.write/, /DOMParser/, /createContextualFragment/, /srcdoc/,
    /\beval\s*\(/, /new Function/, /setTimeout\s*\(\s*['"`]/, /setInterval\s*\(\s*['"`]/,
    /localStorage/, /sessionStorage/, /indexedDB/, /\.cookie/, /caches\./, /serviceWorker/, /postMessage/, /sendBeacon/, /WebSocket/, /XMLHttpRequest/, /EventSource/,
    /console\./, /window\.open/, /navigator\.clipboard/,
  ];
  for (const [name, source] of [...PAGE_SCRIPTS, ...MODULES]) {
    const code = withoutComments(source);
    for (const pattern of forbidden) assert.ok(!pattern.test(code), `${name} uses ${pattern}`);
  }
  // Only the API client talks to the network, and only through the fetch it is given.
  for (const [name, source] of [...PAGE_SCRIPTS, ...MODULES]) {
    const code = withoutComments(source);
    if (name === 'api.mjs') continue;
    const allowed = name === 'app.mjs' ? /globalThis\.fetch\(\.\.\.args\)/g : name === 'ui/session.mjs' ? /globalThis\.fetch/g : /$^/g;
    assert.ok(!/\bfetch\s*\(/.test(code.replace(allowed, '')), `${name} calls fetch`);
  }
});

test('page: every control has a label and a type, steps are headed, and state is said in words', () => {
  const ids = Array.from(HTML_NO_COMMENTS.matchAll(/\sid="([^"]+)"/g), (m) => m[1]);
  assert.equal(new Set(ids).size, ids.length, 'ids are unique');
  const labelled = new Set(Array.from(HTML_NO_COMMENTS.matchAll(/<label for="([^"]+)">([^<]+)<\/label>/g), (m) => m[1]));
  const controls = Array.from(HTML_NO_COMMENTS.matchAll(/<(input|textarea|select)\b([^>]*)>/g));
  assert.ok(controls.length >= 12);
  for (const [, tag, attributes] of controls) {
    const id = /\sid="([^"]+)"/.exec(attributes)?.[1];
    assert.ok(id && labelled.has(id), `<${tag}> ${id ?? attributes} has a label`);
    if (tag === 'input') assert.ok(/\stype="(text|url|password|file|checkbox)"/.test(attributes), `${id} has a type`);
  }
  for (const id of labelled) assert.ok(ids.includes(id), `label for ${id} points at a control`);
  const buttons = Array.from(HTML_NO_COMMENTS.matchAll(/<button\b([^>]*)>([^<]*)<\/button>/g));
  assert.ok(buttons.length >= 9);
  for (const [, attributes, label] of buttons) {
    assert.ok(/type="button"/.test(attributes), `${label}: type="button"`);
    assert.ok(label.trim().length >= 8, `a button says what it does: "${label}"`);
  }
  assert.ok(/<html lang="en">/.test(HTML) && /<title>[^<]+<\/title>/.test(HTML) && /<main id="main">/.test(HTML));
  assert.equal((HTML.match(/<h1/g) ?? []).length, 1);
  for (let stepNumber = 1; stepNumber <= 7; stepNumber++) assert.ok(new RegExp(`<h2 id="step${stepNumber}-heading">Step ${stepNumber}: `).test(HTML));
  for (const section of HTML_NO_COMMENTS.matchAll(/<section aria-labelledby="([^"]+)">/g)) assert.ok(ids.includes(section[1]));
  for (const labelledBy of HTML_NO_COMMENTS.matchAll(/aria-labelledby="([^"]+)"/g)) assert.ok(ids.includes(labelledBy[1]));
  assert.ok(/id="error-box" role="alert"/.test(HTML));
  assert.ok((HTML.match(/role="status" aria-live="polite"/g) ?? []).length >= 7);
  assert.ok(!/tabindex="[1-9]/.test(HTML), 'no forced tab order');
  assert.ok(!/draggable|ondrag|dragstart/i.test(HTML + APP), 'no drag-only controls');
  // The plain-words notes the page must carry.
  for (const phrase of [
    'A ballot cannot be changed or taken back after it is cast.',
    'If this device is compromised, none of this holds.',
    'Your secret key never leaves this page.',
    'It is not saved in the browser.',
    'Your receipt shows that your ballot is on the chain. By itself it does not show how you voted.',
    'anyone who has your receipt can find which published ranking is yours',
    'This page loads nothing from other websites',
  ]) {
    assert.ok(HTML.includes(phrase), phrase);
  }
  // State is never colour alone: the style sheet sets no colour of its own at all.
  assert.ok(!/#[0-9a-f]{3,8}\b|rgb\(|hsl\(|\b(red|green|orange|yellow)\b/i.test(CSS.replace(/\/\*[\s\S]*?\*\//g, '')));
  assert.ok(/:focus-visible\s*{[^}]*outline/.test(CSS), 'a visible focus ring');
  // Every id app.mjs asks for exists in index.html (or is made by app.mjs itself).
  const dynamic = /^(add|up|down|remove)-/;
  const asked = new Set(Array.from(APP.matchAll(/\$\('([^']+)'\)/g), (m) => m[1]));
  for (const id of ['connect-button', 'election-button', 'key-load-button', 'key-create-button', 'review-button', 'check-button', 'result-button']) asked.add(id);
  for (const id of asked) assert.ok(dynamic.test(id) || ids.includes(id), `app.mjs uses #${id}`);
});

test('page: app.mjs drives the whole flow through a stand-in document', async () => {
  const node = await FakeNode.create('ranked5_truncation');
  // The count comes after the voting, as on a real chain: a tallied election takes no ballot,
  // and the page builds none for one (VotingSession.votingPhase).
  const counted = { ballots: 1, condorcet_winner: 3, details: {}, irv_winner: 3, n_candidates: 5, pairwise: [0, 1, 2, 3, 4].map((i) => [0, 1, 2, 3, 4].map((j) => (i === 3 && j !== 3 ? 1 : 0))), ranking: [3, 0, 1, 2, 4], rule: 'irv', tie_broken: false, winner: 3, winners_agree: true };
  await node.addBlock([]);
  const doc = new FakeDocument(HTML_NO_COMMENTS);
  const downloads = [];
  const environment = {
    fetch: node.fetch,
    origin: 'https://node.example',
    readFile: async (file) => file.bytes,
    download: (name, bytes) => downloads.push({ name, bytes }),
  };
  const session = start(doc, environment);
  const $ = (id) => doc.getElementById(id);
  const names = node.raw.config.candidates;
  assert.equal($('script-notice').textContent, '');
  assert.equal($('node-address').value, 'https://node.example');
  assert.equal($('cast-button').disabled, true);

  // Pressing things in the wrong order explains itself and sends nothing.
  await $('connect-button').fire('click');
  assert.equal($('error-box').textContent, 'Choose the genesis file first.');
  await $('review-button').fire('click');
  assert.equal($('error-box').textContent, 'Load an election first.');

  // Step 1 and 2.
  $('genesis-file').files = [{ bytes: node.genesisBytes }];
  await $('connect-button').fire('click');
  assert.equal($('error-box').textContent, '');
  assert.ok($('chain-output').textContent.includes('vectors-chain'));
  assert.ok($('chain-output').textContent.includes(toHex(Genesis.decode(node.genesisBytes).hash)));
  $('election-id').value = node.id;
  await $('election-button').fire('click');
  assert.equal($('error-box').textContent, '');
  for (const name of names) assert.ok($('election-output').textContent.includes(name));
  const checkLines = $('election-checks').children.map((line) => line.textContent);
  assert.ok(checkLines.filter((line) => line.startsWith('Verified:')).length >= 4);
  assert.ok(checkLines.some((line) => line.startsWith('Not verified:')));
  // Candidate names with markup in them are text, in one element, never parsed.
  const tricky = names.findIndex((name) => name.includes('<b>'));
  assert.ok(tricky >= 0);
  assert.equal($(`add-${tricky}`).textContent, `Add ${names[tricky]} to my ranking`);

  // Step 3: a new key (not on the roll), then the voter's real key file.
  $('new-password').value = 'short';
  $('new-password-again').value = 'short';
  await $('key-create-button').fire('click');
  assert.match($('error-box').textContent, /at least 10 characters/);
  assert.equal(session.hasKey, false);
  assert.equal(downloads.length, 0);
  $('new-password').value = PASSWORD;
  $('new-password-again').value = PASSWORD;
  await $('key-create-button').fire('click');
  assert.equal($('error-box').textContent, '');
  assert.equal(downloads.length, 1);
  assert.equal(downloads[0].name, KEY_FILE_NAME);
  const made = await VoterKey.decrypt(downloads[0].bytes, PASSWORD);
  assert.ok($('key-output').textContent.includes(made.publicHex));
  assert.ok($('key-output').textContent.includes('not on the voter roll'));
  assert.equal($('new-password').value, '');
  assert.equal(JSON.parse($('registration-line').value).public, made.publicHex);
  await $('key-forget-button').fire('click');
  assert.equal(session.hasKey, false);

  const voter = 5;
  $('key-password').value = PASSWORD;
  await $('key-load-button').fire('click');
  assert.equal($('error-box').textContent, 'Choose your key file first.');
  assert.equal(session.hasKey, false);
  $('key-file').files = [{ bytes: await new VoterKey(scalarFromHex(node.raw.voter_secrets[voter])).encrypt(PASSWORD, SMALL) }];
  $('key-password').value = 'the wrong password';
  await $('key-load-button').fire('click');
  assert.match($('error-box').textContent, /could not be opened/);
  $('key-password').value = PASSWORD;
  await $('key-load-button').fire('click');
  assert.equal($('error-box').textContent, '');
  assert.equal($('key-password').value, '');
  assert.ok($('key-output').textContent.includes('This key is on the voter roll'));

  // Step 4: rank with the buttons only.
  await $('add-2').fire('click');
  await $('add-0').fire('click');
  await $('add-4').fire('click');
  assert.deepEqual($('ranked-list').children.map((item) => item.children[0].textContent), [names[2], names[0], names[4]]);
  assert.equal($('unranked-list').children.length, 2);
  assert.equal($('up-2').disabled, true);
  assert.equal($('down-4').disabled, true);
  await $('up-4').fire('click');
  assert.equal(doc.activeElement, $('up-4'), 'the keyboard stays on the button that was pressed');
  await $('up-4').fire('click');
  assert.equal(doc.activeElement, $('down-4'), 'at the top, focus moves to the other button of the same candidate');
  await $('remove-0').fire('click');
  assert.equal(doc.activeElement, $('add-0'));
  assert.deepEqual($('ranked-list').children.map((item) => item.children[0].textContent), [names[4], names[2]]);
  assert.equal($('ranking-status').textContent, `Your ranking: 1: ${names[4]}; 2: ${names[2]}. Not ranked: 3.`);

  // Step 5: review, then the tick, then cast.
  await $('review-button').fire('click');
  assert.equal($('error-box').textContent, '');
  assert.ok($('review-output').textContent.includes(names[4]));
  assert.ok($('review-output').textContent.includes('ballot_cast'));
  assert.equal($('cast-button').disabled, true, 'not before the box is ticked');
  assert.equal($('confirm-final').disabled, false);
  // Changing the ranking after the review takes the review back.
  await $('add-1').fire('click');
  assert.equal($('review-output').textContent, '');
  assert.equal($('confirm-final').disabled, true);
  await $('remove-1').fire('click');
  await $('review-button').fire('click');
  // Even if the button were pressed without the tick (a script, a browser quirk), nothing is cast.
  await $('cast-button').fire('click', { evenIfDisabled: true });
  assert.equal($('error-box').textContent, 'Tick the box above the button first.');
  assert.equal(node.ballots.length, 0);
  $('confirm-final').checked = true;
  await $('confirm-final').fire('change');
  assert.equal($('cast-button').disabled, false);
  assert.equal(node.ballots.length, 0);
  await $('cast-button').fire('click');
  assert.equal($('error-box').textContent, '');
  assert.equal(node.ballots.length, 1);
  assert.match($('cast-status').textContent, /cannot be changed now/);
  assert.equal($('cast-button').disabled, true);
  // The key does not stay in the page once the ballot is sent.
  assert.equal(session.hasKey, false);
  assert.equal($('registration-line').value, '');
  assert.match($('key-output').textContent, /your key was removed from this page/);
  await $('review-button').fire('click');
  assert.match($('error-box').textContent, /Load or create your key first/);
  const ballot = node.ballots[0];
  const opened = await kem.openBox(scalarFromHex(node.raw.election_secret), ballot.box, ballotContext(node.config.electionId, ballot.keyImage));
  assert.deepEqual(decodeRanking(opened, node.config), [4, 2]);

  // Step 6: the receipt, saved, loaded again and checked.
  assert.equal($('receipt-image').value, ballot.keyImage.toHex());
  await $('receipt-download-button').fire('click');
  assert.equal(downloads[1].name, RECEIPT_FILE_NAME);
  const saved = decodeReceipt(text(downloads[1].bytes));
  assert.equal(saved.txId, $('receipt-tx').value);
  $('receipt-tx').value = '';
  $('receipt-file').files = [{ bytes: downloads[1].bytes }];
  await $('receipt-file').fire('change');
  assert.equal($('receipt-tx').value, saved.txId);
  await $('check-button').fire('click');
  assert.equal($('error-box').textContent, '');
  assert.match($('check-output').textContent, /^Verified: your ballot is in block 3 /);
  assert.ok($('check-list').children.length >= 4);
  assert.ok($('check-list').children.every((line) => line.textContent.startsWith('Verified:')));
  $('receipt-tx').value = 'ee'.repeat(32);
  await $('check-button').fire('click');
  assert.match($('check-output').textContent, /does not know this transaction/);

  // Step 7: the result, with its table.
  node.result = counted;
  node.state.set(STATE_KEYS.result(node.id), node.result);
  await node.addBlock([]);
  await $('result-button').fire('click');
  assert.equal($('error-box').textContent, '');
  assert.ok($('result-output').textContent.includes(`Winner: ${names[3]}.`));
  assert.ok($('result-output').textContent.includes('Verified: the result is the one recorded on the chain'));
  assert.equal($('result-body').children.length, 5);
  assert.equal($('result-head').children[0].children.length, 6);
  assert.equal($('result-body').children[3].children[1].textContent, '1 (wins)');
  assert.equal($('result-body').children[3].children[4].textContent, 'not applicable');

  // Nothing secret went to the node or into the page's text.
  const secretHex = node.raw.voter_secrets[voter];
  const everything = JSON.stringify(node.requests) + Array.from(doc.fixed.values(), (item) => item.textContent + item.value).join('\n');
  assert.ok(!everything.includes(secretHex) && !everything.includes(BigInt('0x' + secretHex).toString()) && !everything.includes(PASSWORD));
});

test('page: a pairwise election through the page; an incomplete ranking is not reviewed', async () => {
  const node = await FakeNode.create('pairwise3');
  const doc = new FakeDocument(HTML_NO_COMMENTS);
  start(doc, { fetch: node.fetch, origin: 'https://node.example', readFile: async (file) => file.bytes, download: () => {} });
  const $ = (id) => doc.getElementById(id);
  $('genesis-file').files = [{ bytes: node.genesisBytes }];
  await $('connect-button').fire('click');
  $('election-id').value = node.id;
  await $('election-button').fire('click');
  $('key-file').files = [{ bytes: await new VoterKey(scalarFromHex(node.raw.voter_secrets[1])).encrypt(PASSWORD, SMALL) }];
  $('key-password').value = PASSWORD;
  await $('key-load-button').fire('click');
  assert.equal($('error-box').textContent, '');
  await $('add-2').fire('click');
  await $('review-button').fire('click');
  assert.match($('error-box').textContent, /2 candidates are not ranked yet/);
  assert.equal($('review-output').textContent, '');
  assert.equal($('confirm-final').disabled, true);
  await $('add-0').fire('click');
  await $('add-1').fire('click');
  await $('review-button').fire('click');
  assert.equal($('error-box').textContent, '');
  $('confirm-final').checked = true;
  await $('confirm-final').fire('change');
  await $('cast-button').fire('click');
  assert.equal($('error-box').textContent, '');
  assert.equal(node.ballots.length, 1);
  const bits = node.ballots[0].ciphertexts.map((ct) => Number(decrypt(scalarFromHex(node.raw.election_secret), ct, 1n)));
  assert.deepEqual(bits, Array.from(rankingBits([2, 0, 1], 3)));
  await $('check-button').fire('click');
  assert.match($('check-output').textContent, /^Verified: your ballot is in block 2 /);
  // No result yet: the page says so instead of showing an empty table.
  await $('result-button').fire('click');
  assert.match($('result-output').textContent, /no result yet/i);
});

// -- step 7 with an explanation of the count (web/js/medivote/tallyview.mjs) ------------------

// Explanations made by Python: the vectors of tallyview.test.mjs, which
// tests/unit/test_tally_report.py writes and keeps current.
const EXPLANATIONS = (() => {
  const source = readFileSync(join(here, 'tallyview.test.mjs'), 'utf8');
  const begin = source.indexOf('const VECTORS = [');
  const end = source.indexOf('// END GENERATED VECTORS');
  assert.ok(begin > 0 && end > begin, 'the generated vectors of tallyview.test.mjs');
  const text = source.slice(begin + 'const VECTORS = '.length, end).trim().replace(/;$/, '').replace(/,\s*\]$/, ']');
  return new Map(JSON.parse(text).map((vector) => [vector.name, vector.obj]));
})();

/** The stored result (docs/TRANSACTIONS.md, "The result") that an explanation's facts describe. */
function storedResultOf(obj) {
  const f = obj.facts;
  const tally = { ballots: f.ballots, condorcet_winner: f.condorcet_winner, details: {}, irv_winner: f.irv_winner, n_candidates: f.n_candidates, pairwise: f.pairwise, ranking: f.ranking, rule: f.rule, tie_broken: f.tie_broken, winner: f.winner, winners_agree: f.condorcet_winner === f.irv_winner };
  return {
    ballots: f.ballots, condorcet_winner: f.condorcet_winner, counted: f.ballots, irv_winner: f.irv_winner, mode: 'encrypted_ranking', note: null,
    pairwise: f.pairwise, rule: f.rule, spoiled: 0, tally, tie_seed: '00'.repeat(32), winner: f.winner,
    winners_differ: f.condorcet_winner !== null && f.irv_winner !== null && f.condorcet_winner !== f.irv_winner,
  };
}

test('result: an explanation is laid out only when it is about the result on the chain', () => {
  assert.ok(EXPLANATIONS.size >= 10);
  for (const [name, obj] of EXPLANATIONS) {
    const result = storedResultOf(obj);
    const explained = explainedResult(obj, result, obj.candidates);
    assert.equal(explained.ok, true, `${name}: ${explained.problem}`);
    assert.equal(explained.title, obj.title);
    assert.deepEqual(explained.sections.map((section) => section.id), obj.sections.map((section) => section.id));
    // The paragraph on whether the two winners agree is the one Python wrote.
    const section = obj.sections.find((entry) => entry.id === 'agreement');
    assert.ok(section, `${name} has the agreement section`);
    assert.deepEqual(explained.agreement, section.paragraphs);
    assert.ok(explained.agreement.length >= 1);
    // The older, flat shape of a result (no `tally` inside) is compared as far as it goes.
    assert.equal(explainedResult(obj, result.tally, obj.candidates).ok, true, name);
  }

  const obj = EXPLANATIONS.get('centre_squeeze');
  const result = storedResultOf(obj);
  const refused = (explanation, against = result, names = obj.candidates) => {
    const answer = explainedResult(explanation, against, names);
    assert.equal(answer.ok, false);
    assert.equal(answer.sections, undefined);
    return answer.problem;
  };
  const withFacts = (changes) => ({ ...obj, facts: { ...obj.facts, ...changes } });
  // Other numbers than the chain's: each is named.
  assert.match(refused(obj, { ...result, pairwise: [[0, 342, 342], [512, 0, 555], [512, 299, 0]] }), /the head-to-head table/);
  assert.match(refused(obj, { ...result, winner: 2 }), /the winner/);
  assert.match(refused(obj, { ...result, irv_winner: 1 }), /the instant-runoff winner/);
  assert.match(refused(obj, { ...result, condorcet_winner: null }), /the head-to-head winner/);
  assert.match(refused(obj, { ...result, rule: 'irv' }), /the counting rule/);
  assert.match(refused(obj, { ...result, tally: { ...result.tally, ballots: 853 } }), /the number of ballots counted/);
  assert.match(refused(obj, { ...result, tally: { ...result.tally, ranking: [2, 1, 0] } }), /the order of finish/);
  assert.match(refused(obj, { ...result, tally: { ...result.tally, tie_broken: true } }), /whether a tie was broken/);
  assert.match(refused(withFacts({ winner: 2 })), /the winner/);
  // Other candidates, or the same ones in another order.
  assert.match(refused(obj, result, ['Elle', 'Key', 'Don']), /the candidates/);
  assert.match(refused(obj, result, ['Elle', 'Don', 'Kay']), /the candidates/);
  // A paragraph of the wrong kind for these two winners ("the same person" when they differ).
  assert.match(refused(withFacts({ agreement: { ...obj.facts.agreement, status: 'same' } })), /whether the two winners are the same candidate/);
  const same = EXPLANATIONS.get('ranked_pairs_plain');
  if (same.facts.condorcet_winner !== null && same.facts.condorcet_winner === same.facts.irv_winner) {
    const lying = { ...same, facts: { ...same.facts, agreement: { ...same.facts.agreement, status: 'different' } } };
    assert.equal(explainedResult(lying, storedResultOf(same), same.candidates).ok, false);
  }
  // Not an explanation at all, and no result to compare with.
  for (const bad of [null, [], 'text', {}, { ...obj, version: 2 }, { ...obj, extra: 1 }, { ...obj, title: 'a\nb' }]) {
    assert.match(refused(bad), /not an explanation of a count/);
  }
  for (const none of [null, 'x', 7, [], {}, { winner: 1 }]) assert.match(refused(obj, none), /no result on the chain/);
  assert.equal(explainedResult(obj, undefined, obj.candidates).ok, false);

  // The file's text.
  assert.deepEqual(parseExplanation(JSON.stringify(obj)), { ok: true, obj });
  assert.equal(parseExplanation('{not json').ok, false);
  assert.equal(parseExplanation(' '.repeat(1024 * 1024 + 1)).ok, false);
  assert.equal(parseExplanation(7).ok, false);
});

test('result: the page says in plain words whether the two winners agree', () => {
  const names = ['Ada', 'Grace', 'Linus'];
  const squeeze = { ballots: 100, condorcet_winner: 1, irv_winner: 0, pairwise: [[0, 45, 55], [55, 0, 60], [45, 40, 0]], rule: 'condorcet_irv', winner: 1 };
  assert.equal(
    agreementSentence(summariseResult(squeeze, names)),
    'No, they are different people. Grace wins every head-to-head contest, but an instant runoff elects Ada. The counting rule decides this election.',
  );
  assert.equal(
    agreementSentence(summariseResult({ ...squeeze, irv_winner: 1 }, names)),
    'Yes, they are the same person. Grace wins every head-to-head contest, and an instant runoff elects Grace too.',
  );
  const cycle = { ...squeeze, condorcet_winner: null, irv_winner: 2, pairwise: [[0, 6, 3], [3, 0, 6], [6, 3, 0]], winner: 2 };
  assert.equal(agreementSentence(summariseResult(cycle, names)), 'There is nobody to compare: no candidate wins every head-to-head contest. An instant runoff elects Linus.');
  assert.match(agreementSentence(summariseResult({ ...squeeze, irv_winner: null }, names)), /^This cannot be said for this election: there is no instant-runoff count\./);
  // The head-to-head winner is the one the table gives, not the one the node names.
  assert.match(agreementSentence(summariseResult({ ...squeeze, condorcet_winner: 0 }, names)), /^No, they are different people\. Grace wins/);
  // A tie broken is read from the stored result's tally as well.
  assert.equal(summariseResult({ ...squeeze, tally: { tie_broken: true } }, names).tieBroken, true);
  assert.equal(summariseResult({ ...squeeze, tally: { tie_broken: false } }, names).tieBroken, false);
  assert.equal(summariseResult({ ...squeeze, tally: null }, names).tieBroken, false);
});

test('page: step 7 shows the explanation of the count through tallyview, and only one about this result', async () => {
  const node = await FakeNode.create('ranked4');
  const names = node.raw.config.candidates;
  // An explanation Python made for four candidates, carried over to this election's names:
  // its numbers are this election's result, its sentences still talk of Ada and Ben.
  const obj = { ...EXPLANATIONS.get('three_way_borda'), candidates: names };
  node.result = storedResultOf(obj);
  node.state.set(STATE_KEYS.result(node.id), node.result);
  await node.addBlock([]);
  const doc = new FakeDocument(HTML_NO_COMMENTS);
  start(doc, { fetch: node.fetch, origin: 'https://node.example', readFile: async (file) => file.bytes, download: () => {} });
  const $ = (id) => doc.getElementById(id);
  const fileOf = (value) => [{ bytes: new TextEncoder().encode(typeof value === 'string' ? value : JSON.stringify(value)) }];
  $('genesis-file').files = [{ bytes: node.genesisBytes }];
  await $('connect-button').fire('click');
  $('election-id').value = node.id;

  // Without a file: the result, and the page's own sentence from the result's numbers.
  await $('result-button').fire('click');
  assert.equal($('error-box').textContent, '');
  assert.ok($('result-output').textContent.includes(`Winner: ${names[obj.facts.winner]}.`));
  assert.ok($('result-output').textContent.includes('Verified: the result is the one recorded on the chain'));
  assert.equal(
    $('agreement-output').textContent,
    `No, they are different people. ${names[obj.facts.condorcet_winner]} wins every head-to-head contest, but an instant runoff elects ${names[obj.facts.irv_winner]}. The counting rule decides this election.`,
  );
  assert.match($('explanation-output').textContent, /^No explanation file was chosen/);

  // With the explanation: the paragraph Python wrote, and every section as elements of text.
  $('explanation-file').files = fileOf(obj);
  await $('result-button').fire('click');
  assert.equal($('error-box').textContent, '');
  const agreement = obj.sections.find((section) => section.id === 'agreement').paragraphs;
  assert.deepEqual($('agreement-output').children.map((child) => [child.tagName, child.textContent]), agreement.map((text) => ['p', text]));
  assert.match(agreement[0], /^No, they are different people\./);
  const shown = $('explanation-output').children;
  assert.match(shown[0].textContent, /comes from the file you chose.*not checked by this page/);
  assert.deepEqual(shown.filter((child) => child.tagName === 'h4').map((child) => child.textContent), obj.sections.map((section) => section.heading));
  const tables = shown.filter((child) => child.tagName === 'table');
  assert.equal(tables.length, obj.sections.filter((section) => section.table !== null).length);
  // The head-to-head table is rebuilt from the numbers, with this election's names.
  assert.equal(tables[0].children[0].tagName, 'caption');
  assert.deepEqual(tables[0].children[1].children[0].children.map((cell) => cell.textContent), ['Contest', 'Votes', 'Result']);
  assert.equal(tables[0].children[2].children[0].children[0].textContent, `${names[0]} v ${names[1]}`);
  assert.equal(tables[0].children[2].children[0].children[0].attributes.scope, 'row');
  for (const section of obj.sections) {
    for (const text of [...section.paragraphs, ...section.notes]) assert.ok($('explanation-output').textContent.includes(text));
  }

  // An explanation with other numbers, or of other candidates, or that is no explanation: not shown at all.
  const others = [
    [{ ...obj, facts: { ...obj.facts, winner: (obj.facts.winner + 1) % 4 } }, /is not shown\. This explanation is not about the result on the chain\. It differs in: the winner/],
    [EXPLANATIONS.get('three_way_borda'), /It differs in: the candidates/],
    [EXPLANATIONS.get('centre_squeeze'), /It differs in: the candidates/],
    [{ ...obj, sections: [] }, /is not shown\. This is not an explanation of a count/],
    ['<img src=x onerror=alert(1)>', /is not shown\. The explanation file is not JSON\./],
  ];
  for (const [file, pattern] of others) {
    $('explanation-file').files = fileOf(file);
    await $('result-button').fire('click');
    assert.equal($('error-box').textContent, '');
    assert.match($('explanation-output').textContent, pattern);
    assert.equal($('explanation-output').children.length, 0);
    // The page's own sentence stays; the file's paragraph is not put in its place.
    assert.match($('agreement-output').textContent, /^No, they are different people\. /);
    assert.equal($('agreement-output').children.length, 0);
  }
});

// -- what a reviewer's reading of the page changed ------------------------------------------

test('flow: a node of a chain with another genesis file is refused when connecting', async () => {
  const node = await FakeNode.create('ranked4');
  const mine = toHex(Genesis.decode(node.genesisBytes).hash);
  const saying = (extra) => async (url, init) => {
    const response = await node.fetch(url, init);
    if (new URL(url).pathname !== '/v1/status') return response;
    return reply(200, { ...JSON.parse(await response.text()), ...extra });
  };
  for (const [extra, refused] of [
    [{ genesis_hash: mine }, false],
    [{}, false], // an older node that does not say
    [{ genesis_hash: 'ab'.repeat(32) }, true],
    [{ genesis_hash: mine.toUpperCase() }, true],
    [{ genesis_hash: mine + '00' }, true],
  ]) {
    const session = new VotingSession({ fetch: saying(extra) });
    session.loadGenesis(node.genesisBytes);
    if (refused) {
      await assert.rejects(session.connect('https://node.example'), (error) => error instanceof FlowError && /another genesis file/.test(error.message), JSON.stringify(extra));
      assert.equal(session.client, null);
    } else {
      assert.equal((await session.connect('https://node.example')).chainId, 'vectors-chain');
    }
  }
});

test('page: with a node that proves nothing, the page builds no ballot and enables no cast button', async () => {
  const node = await FakeNode.create('ranked4', 'no-state');
  const doc = new FakeDocument(HTML_NO_COMMENTS);
  start(doc, { fetch: node.fetch, origin: 'https://node.example', readFile: async (file) => file.bytes, download: () => {} });
  const $ = (id) => doc.getElementById(id);
  $('genesis-file').files = [{ bytes: node.genesisBytes }];
  await $('connect-button').fire('click');
  $('election-id').value = node.id;
  await $('election-button').fire('click');
  assert.equal($('error-box').textContent, '');
  assert.ok($('election-checks').children.some((line) => line.textContent.startsWith('Not verified: the election key')));
  $('key-file').files = [{ bytes: await new VoterKey(scalarFromHex(node.raw.voter_secrets[1])).encrypt(PASSWORD, SMALL) }];
  $('key-password').value = PASSWORD;
  await $('key-load-button').fire('click');
  assert.equal($('error-box').textContent, '');
  assert.equal($('key-password').value, '');
  for (const candidate of [3, 2, 1, 0]) await $(`add-${candidate}`).fire('click');
  await $('review-button').fire('click');
  assert.match($('error-box').textContent, /^Your ballot was not built, and nothing was sent\. This page could not verify: the election key /);
  assert.equal($('review-output').textContent, '');
  assert.equal($('confirm-final').disabled, true);
  assert.equal($('cast-button').disabled, true);
  await $('cast-button').fire('click', { evenIfDisabled: true });
  assert.equal(node.requests.filter((r) => r.method === 'POST').length, 0);
  assert.equal(node.ballots.length, 0);
});

test('api: the result route gives the result with a proof when the chain holds it, and says so when it differs', async () => {
  const node = await FakeNode.create('ranked4');
  const client = new NodeClient('https://node.example', { genesis: Genesis.decode(node.genesisBytes), fetch: node.fetch });
  // No result yet.
  assert.deepEqual(await client.result(node.id), { status: 'open', failure: null, result: null, height: node.blocks.length, checks: [] });
  node.result = storedResultOf(EXPLANATIONS.get('three_way_borda'));
  node.state.set(STATE_KEYS.result(node.id), node.result);
  await node.addBlock([]);
  const proved = await client.result(node.id);
  assert.equal(proved.status, 'tallied');
  assert.deepEqual(proved.result, node.result);
  assert.deepEqual(proved.checks.map((item) => item.ok), [true]);
  assert.match(proved.checks[0].what, /^the result is the one recorded on the chain/);
  // The route says another winner than the state holds: the check fails, it is not "unverified".
  const lying = new NodeClient('https://node.example', {
    genesis: Genesis.decode(node.genesisBytes),
    fetch: async (url, init) => {
      const response = await node.fetch(url, init);
      if (!new URL(url).pathname.endsWith('/result')) return response;
      const body = JSON.parse(await response.text());
      return reply(200, { ...body, data: { ...body.data, result: { ...body.data.result, winner: 2 } } });
    },
  });
  const answer = await lying.result(node.id);
  assert.deepEqual(answer.checks.map((item) => item.ok), [false]);
  assert.match(answer.checks[0].detail, /holds another result/);
});

test('page: without a file, step 7 shows the node\'s explanation, and only one about the proved result', async () => {
  const node = await FakeNode.create('ranked4');
  const names = node.raw.config.candidates;
  const obj = { ...EXPLANATIONS.get('three_way_borda'), candidates: names };
  node.result = storedResultOf(obj);
  node.state.set(STATE_KEYS.result(node.id), node.result);
  await node.addBlock([]);
  const doc = new FakeDocument(HTML_NO_COMMENTS);
  start(doc, { fetch: node.fetch, origin: 'https://node.example', readFile: async (file) => file.bytes, download: () => {} });
  const $ = (id) => doc.getElementById(id);
  $('genesis-file').files = [{ bytes: node.genesisBytes }];
  await $('connect-button').fire('click');
  $('election-id').value = node.id;

  // The node has no explanation (its 404): the page says so and keeps its own sentence.
  await $('result-button').fire('click');
  assert.equal($('error-box').textContent, '');
  assert.match($('explanation-output').textContent, /^No explanation file was chosen, and the node has no explanation of this count\./);
  assert.equal(node.requests.filter((request) => request.url.endsWith('/explanation')).length, 1, 'the node was asked, once');

  // The node's explanation of this result: shown, and said to be the node's.
  node.explanation = obj;
  await $('result-button').fire('click');
  assert.equal($('error-box').textContent, '');
  const shown = $('explanation-output').children;
  assert.match(shown[0].textContent, /^This explanation comes from the node\..*compared with the result above and are the same.*not checked by this page/);
  assert.deepEqual(shown.filter((child) => child.tagName === 'h4').map((child) => child.textContent), obj.sections.map((section) => section.heading));
  const agreement = obj.sections.find((section) => section.id === 'agreement').paragraphs;
  assert.deepEqual($('agreement-output').children.map((child) => child.textContent), agreement);
  assert.ok($('result-output').textContent.includes('Verified: the result is the one recorded on the chain'));

  // A node whose explanation is about other numbers, other candidates, or is no explanation: nothing of it is shown.
  const lies = [
    [{ ...obj, facts: { ...obj.facts, winner: (obj.facts.winner + 1) % 4 } }, /^The node's explanation is not shown\. This explanation is not about the result on the chain\. It differs in: the winner/],
    [{ ...obj, facts: { ...obj.facts, pairwise: obj.facts.pairwise.map((row, i) => row.map((count, j) => (i === j ? 0 : count + 1))) } }, /It differs in: the head-to-head table/],
    [EXPLANATIONS.get('three_way_borda'), /It differs in: the candidates/],
    [{ ...obj, sections: [] }, /^The node's explanation is not shown\. This is not an explanation of a count/],
    [{ html: '<img src=x onerror=alert(1)>' }, /^The node's explanation is not shown\. This is not an explanation of a count/],
  ];
  for (const [explanation, pattern] of lies) {
    node.explanation = explanation;
    await $('result-button').fire('click');
    assert.equal($('error-box').textContent, '');
    assert.match($('explanation-output').textContent, pattern);
    assert.equal($('explanation-output').children.length, 0);
    assert.match($('agreement-output').textContent, /^No, they are different people\. /);
    assert.ok($('result-output').textContent.includes(`Winner: ${names[obj.facts.winner]}.`), 'the result itself stays');
  }
  // An answer that is not `{height, data: object}` at all: the result stays, the explanation is said to be missing.
  for (const explanation of [[1, 2], 'text', null]) {
    node.explanation = explanation;
    await $('result-button').fire('click');
    assert.equal($('error-box').textContent, '');
    assert.match($('explanation-output').textContent, /^The node's explanation of the count could not be loaded\. The node's answer is malformed/);
    assert.ok($('result-output').textContent.includes(`Winner: ${names[obj.facts.winner]}.`));
  }
  // A file the voter chose wins over the node: the node is not asked.
  node.explanation = obj;
  const before = node.requests.length;
  $('explanation-file').files = [{ bytes: new TextEncoder().encode(JSON.stringify(obj)) }];
  await $('result-button').fire('click');
  assert.match($('explanation-output').children[0].textContent, /^This explanation comes from the file you chose\./);
  assert.equal(node.requests.slice(before).filter((request) => request.url.endsWith('/explanation')).length, 0);
});

test('flow: no ballot is built or sent outside the voting period, whatever the node says', async () => {
  const posts = (node) => node.requests.filter((request) => request.method === 'POST').length;
  const refused = async (node, pattern) => {
    const session = await sessionFor(node, 0);
    const summary = await session.loadElection(node.id);
    assert.equal(summary.canVote, true, 'the key and the rings are there and proved: only the time is wrong');
    assert.equal(session.votingPhase().open, false);
    await assert.rejects(session.prepare([0, 1, 2, 3]), (error) => {
      assert.ok(error instanceof FlowError, `${error?.constructor?.name}: ${error?.message}`);
      assert.match(error.message, /^Your ballot was not built, and nothing was sent\. /);
      assert.match(error.message, pattern);
      return true;
    });
    // Nothing was built: there is nothing to cast, and nothing left the page.
    await assert.rejects(session.cast(), (error) => error instanceof FlowError && error.message === 'Review your ballot first.');
    await assert.rejects(session.prepare([0, 1, 2, 3], { acceptUnverified: true }), FlowError, 'no option opens the voting period');
    assert.equal(posts(node), 0);
  };

  // The node's own word for the status: anything but "open" builds nothing.
  for (const [status, pattern] of [
    ['setup', /has not opened yet \(it opens 1970-01-01 00:00:01 UTC\)/],
    ['ready', /has not opened yet/],
    ['closed', /Voting in this election is over\./],
    ['tallied', /Voting in this election is over\./],
    ['failed', /was abandoned/],
    [null, /does not say that this election is open for voting \(it reports the status: unknown\)/],
    ['OPEN', /does not say that this election is open/],
    [7, /does not say that this election is open/],
  ]) {
    const node = await FakeNode.create('ranked4');
    node.status = status;
    await refused(node, pattern);
  }

  // A node that says "open" while the blocks the validators signed say otherwise:
  // the chain's own clock wins.  (The fixture elections open at 1000 and close at 2000.)
  for (const [blockTimeMs, pattern] of [
    [1, /is from before the opening.*has not opened yet/],
    [999, /is from before the opening/],
    [2000, /is from after the close.*Voting in this election is over\./],
    [1797465600000, /is from after the close/],
  ]) {
    const node = await FakeNode.create('ranked4');
    node.blockTimeMs = blockTimeMs;
    await node.addBlock([]);
    await refused(node, pattern);
  }

  // Inside the period, at its very first and very last millisecond, the ballot is built and sent.
  for (const blockTimeMs of [1000, 1999]) {
    const node = await FakeNode.create('ranked4');
    node.blockTimeMs = blockTimeMs;
    await node.addBlock([]);
    const session = await sessionFor(node, 0);
    await session.loadElection(node.id);
    assert.deepEqual(session.votingPhase(), { open: true, reason: '' });
    await session.prepare([0, 1, 2, 3]);
    await session.cast();
    assert.equal(posts(node), 1);
  }
});
