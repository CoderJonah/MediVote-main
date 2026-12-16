// tx.mjs against the Python node (medivote/chain/tx.py) and against its own rules.

import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

import { canonicalBytes, fromHex, toHex } from '../js/medivote/codec.mjs';
import { ValidationError } from '../js/medivote/election.mjs';
import { EncodingError } from '../js/medivote/errors.mjs';
import { utf8 } from '../js/medivote/hash.mjs';
import {
  BALLOT_TX_TYPE,
  MAX_PAYLOAD_DEPTH,
  MAX_TX_BYTES,
  Tx,
  ballotPayload,
  ballotTx,
  isChainId,
  isTxType,
  unsignedTx,
} from '../js/medivote/tx.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const vectorsFile =
  process.env.MEDIVOTE_BALLOT_VECTORS || join(here, '..', '..', 'tests', 'vectors', 'ballot_v1.json');
const DOCUMENT = JSON.parse(readFileSync(vectorsFile, 'utf8'));
const V = DOCUMENT.deterministic.tx;

const invalid = (fn) => assert.throws(fn, (error) => error instanceof ValidationError);
const nested = (depth) => {
  let value = {};
  for (let i = 0; i < depth; i++) value = { k: value };
  return value;
};

test('tx: unsigned envelopes and both ids agree with Python', () => {
  assert.ok(V.unsigned.length >= 3);
  for (const item of V.unsigned) {
    const tx = unsignedTx(item.chain_id, item.type, item.payload);
    assert.equal(tx.toHex(), item.encoded);
    assert.equal(toHex(tx.encode()), item.encoded);
    assert.equal(toHex(tx.txId), item.tx_id);
    assert.equal(toHex(tx.contentId), item.content_id);
    assert.equal(tx.isSigned, false);
    assert.equal(tx.signer, null);
    assert.equal(tx.signature, null);
    assert.deepEqual(tx.toObj(), {
      chain_id: item.chain_id,
      payload: item.payload,
      signature: null,
      signer: null,
      type: item.type,
    });
    const decoded = Tx.decode(fromHex(item.encoded));
    assert.equal(toHex(decoded.txId), item.tx_id);
    assert.equal(toHex(decoded.contentId), item.content_id);
    assert.deepEqual(decoded.payload, item.payload);
  }
});

test('tx: a signed envelope decodes and keeps its ids (the signature is not verified here)', () => {
  const tx = Tx.decode(fromHex(V.signed.encoded));
  assert.equal(tx.isSigned, true);
  assert.equal(tx.signer.length, 32);
  assert.equal(tx.signature.length, 64);
  assert.equal(toHex(tx.txId), V.signed.tx_id);
  assert.equal(toHex(tx.contentId), V.signed.content_id);
  assert.equal(tx.toHex(), V.signed.encoded);
  // Another signature: another tx id, the same content id.
  const other = new Tx(tx.chainId, tx.type, tx.payload, tx.signer, new Uint8Array(64));
  assert.notEqual(toHex(other.txId), V.signed.tx_id);
  assert.equal(toHex(other.contentId), V.signed.content_id);
  // A signed and an unsigned transaction never share a content id.
  assert.notEqual(toHex(unsignedTx(tx.chainId, tx.type, tx.payload).contentId), V.signed.content_id);
});

test('tx: the ballot transaction of every Python ballot is rebuilt byte for byte', () => {
  const configs = new Map(DOCUMENT.deterministic.elections.fixtures.map((fixture) => [fixture.name, fixture.config]));
  assert.ok(DOCUMENT.ballots.cases.length >= 7);
  for (const item of DOCUMENT.ballots.cases) {
    const tx = ballotTx(configs.get(item.election).chain_id, item.ballot);
    assert.equal(tx.toHex(), item.tx.encoded);
    assert.equal(toHex(tx.txId), item.tx.tx_id);
    assert.equal(toHex(tx.contentId), item.tx.content_id);
    assert.equal(tx.type, 'ballot_cast');
    assert.deepEqual(tx.payload, { ballot: item.ballot, election_id: item.ballot.election_id });
  }
});

test('tx: the type name and the payload shape of a ballot transaction are two parameters', () => {
  const ballot = DOCUMENT.ballots.cases[0].ballot;
  assert.equal(BALLOT_TX_TYPE, 'ballot_cast');
  const payload = { ballot, election_id: ballot.election_id };
  assert.deepEqual(ballotPayload(ballot), payload);
  const standard = ballotTx('chain', ballot);
  assert.equal(standard.toHex(), unsignedTx('chain', 'ballot_cast', payload).toHex());
  const renamed = ballotTx('chain', ballot, 'vote');
  assert.equal(renamed.type, 'vote');
  assert.deepEqual(renamed.payload, payload);
  const reshaped = ballotTx('chain', ballot, 'vote', { election_id: ballot.election_id, body: ballot });
  assert.deepEqual(Object.keys(reshaped.payload).sort(), ['body', 'election_id']);
  assert.notEqual(toHex(reshaped.txId), toHex(standard.txId));
});

test('tx: what Python refuses to build is refused here', () => {
  for (const item of V.invalid) invalid(() => unsignedTx(item.chain_id, item.type, item.payload));
  for (const payload of [null, 'x', 5, [], new Map(), new (class Payload {})()]) invalid(() => unsignedTx('c', 't', payload));
  invalid(() => unsignedTx('c', 't', { n: 1.5 }));
  invalid(() => unsignedTx('c', 't', { n: 2 ** 53 }));
  invalid(() => unsignedTx('c', 't', { n: 5n }));
  invalid(() => unsignedTx('c', 't', { bytes: new Uint8Array(4) }));
  invalid(() => unsignedTx('c', 't', { text: 'a\ud800' }));
  invalid(() => unsignedTx('c', 't', { '': 1 }));
  invalid(() => unsignedTx('c', 't', { value: undefined }));
  invalid(() => unsignedTx('c\n', 't', {}));
  invalid(() => unsignedTx('c', 'T', {}));
  invalid(() => unsignedTx('c', 't\n', {}));
  invalid(() => unsignedTx(5, 't', {}));
  invalid(() => new Tx('c', 't', {}, new Uint8Array(32), null));
  invalid(() => new Tx('c', 't', {}, null, new Uint8Array(64)));
  invalid(() => new Tx('c', 't', {}, new Uint8Array(31), new Uint8Array(64)));
  invalid(() => new Tx('c', 't', {}, new Uint8Array(32), new Uint8Array(63)));
  invalid(() => new Tx('c', 't', {}, 'aa'.repeat(32), 'bb'.repeat(64)));
  assert.equal(isChainId('a-b'), true);
  assert.equal(isTxType('ballot_cast'), true);
  assert.equal(isTxType('1x'), false);
  assert.equal(isTxType('a-b'), false);
  assert.equal(isTxType(''), false);
});

test('tx: size and depth limits are the Python limits', () => {
  assert.equal(MAX_TX_BYTES, 262144);
  unsignedTx('c', 't', nested(MAX_PAYLOAD_DEPTH)); // payload at depth 0, sixteen levels below it
  invalid(() => unsignedTx('c', 't', nested(MAX_PAYLOAD_DEPTH + 1)));
  const overhead = unsignedTx('c', 't', { p: '' }).encode().length;
  const fits = unsignedTx('c', 't', { p: 'x'.repeat(MAX_TX_BYTES - overhead) });
  assert.equal(fits.encode().length, MAX_TX_BYTES);
  invalid(() => unsignedTx('c', 't', { p: 'x'.repeat(MAX_TX_BYTES - overhead + 1) }));
});

test('tx: a transaction cannot be changed after its id is computed', () => {
  const payload = { ballot: { list: [1, 2, { deep: 'x' }] } };
  const tx = unsignedTx('c', 't', payload);
  const id = toHex(tx.txId);
  payload.ballot.list.push(3);
  payload.extra = 1;
  assert.throws(() => tx.payload.ballot.list.push(4), TypeError);
  assert.throws(() => { tx.payload.more = 1; }, TypeError);
  assert.throws(() => { tx.payload.ballot.list[2].deep = 'y'; }, TypeError);
  assert.throws(() => { tx.type = 'other'; }, TypeError);
  tx.encode()[0] = 0; // a copy
  tx.txId[0] ^= 1; // a copy
  const copy = tx.toObj();
  copy.payload.ballot.list.push(5); // a fresh, mutable copy
  assert.equal(toHex(tx.txId), id);
  assert.deepEqual(tx.toObj().payload, { ballot: { list: [1, 2, { deep: 'x' }] } });
  assert.equal(toHex(unsignedTx('c', 't', tx.toObj().payload).txId), id);
});

test('tx: decoding accepts exactly the canonical bytes of a transaction', () => {
  const item = V.unsigned[0];
  const obj = { chain_id: item.chain_id, payload: item.payload, signature: null, signer: null, type: item.type };
  const encode = (value) => canonicalBytes(value);
  assert.equal(toHex(Tx.decode(encode(obj)).txId), item.tx_id);
  for (const change of [
    (o) => { delete o.signer; },
    (o) => { o.extra = 1; },
    (o) => { o.signer = 'aa'.repeat(32); }, // a signer without a signature
    (o) => { o.signer = 'AA'.repeat(32); o.signature = 'bb'.repeat(64); },
    (o) => { o.signer = 'aa'.repeat(31); o.signature = 'bb'.repeat(64); },
    (o) => { o.signer = 5; o.signature = 6; },
    (o) => { o.payload = []; },
    (o) => { o.type = 'Ballot'; },
  ]) {
    const copy = structuredClone(obj);
    change(copy);
    invalid(() => Tx.decode(encode(copy)));
    invalid(() => Tx.fromObj(copy));
  }
  invalid(() => Tx.fromObj([obj]));
  invalid(() => Tx.fromObj(null));
  const notCanonical = (text) => assert.throws(() => Tx.decode(utf8(text)), (error) => error instanceof EncodingError);
  const text = new TextDecoder().decode(encode(obj));
  notCanonical(' ' + text);
  notCanonical(text + '\n');
  notCanonical(text.replace('"chain_id"', '"chain_id" '));
  notCanonical('{"type":"t","chain_id":"c","payload":{},"signature":null,"signer":null}'); // keys not sorted
  notCanonical('not json');
  assert.throws(() => Tx.decode(text), (error) => error instanceof EncodingError); // a string is not bytes
  assert.throws(() => Tx.decode(new Uint8Array(MAX_TX_BYTES + 1)), (error) => error instanceof EncodingError);
});
