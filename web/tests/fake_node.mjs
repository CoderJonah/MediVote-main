// A small node for the page tests: a four-validator chain with one election
// from the vectors, answering what medivote/node/rpc.py and routes.py answer.
// Not a test itself; shared by ui.test.mjs and review_page.test.mjs.

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { STATE_KEYS, precommitSignBytes } from '../js/medivote/api.mjs';
import { RankedBallot, verifyRankedBallot } from '../js/medivote/ballot.mjs';
import { canonicalBytes, fromHex, hashObj, taggedHash, toHex } from '../js/medivote/codec.mjs';
import { ElectionConfig } from '../js/medivote/election.mjs';
import { Point } from '../js/medivote/group.mjs';
import { concatBytes } from '../js/medivote/hash.mjs';
import { merkleProof, merkleRoot } from '../js/medivote/merkle.mjs';
import { PairwiseBallot, verifyPairwiseBallot } from '../js/medivote/pairwise.mjs';
import { assignRings } from '../js/medivote/roll.mjs';
import { Tx, unsignedTx } from '../js/medivote/tx.mjs';
import { u } from './helpers.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const VECTORS = JSON.parse(readFileSync(join(here, '..', '..', 'tests', 'vectors', 'ballot_v1.json'), 'utf8'));

export const flip = (hex) => (hex[0] === '0' ? '1' : '0') + hex.slice(1);
export const fixtureRaw = (name) => VECTORS.deterministic.elections.fixtures.find((item) => item.name === name);

export function reply(status, body) {
  return { ok: status >= 200 && status < 300, status, text: async () => (typeof body === 'string' ? body : JSON.stringify(body)) };
}

/**
 * A block answer as the node sends it (medivote/node/rpc.py): the hex of the
 * canonical bytes of the block and of its commit.  The fakes below build and
 * change answers as objects and pass them through here last.
 */
export function wireBlock(body) {
  const out = { ...body };
  if (body.block !== undefined && typeof body.block !== 'string') out.block = toHex(canonicalBytes(body.block));
  if (body.commit !== undefined && body.commit !== null && typeof body.commit !== 'string') out.commit = toHex(canonicalBytes(body.commit));
  return out;
}

const subtle = globalThis.crypto.subtle;

/** A node of a four-validator chain with one election from the vectors.  `evil` switches on one lie. */
export class FakeNode {
  /**
   * `change(config)` returns another definition object for the election (a
   * hostile title, say); its id is then the one of the changed definition.
   */
  static async create(fixtureName, evil = null, change = null) {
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
    let raw = fixtureRaw(fixtureName);
    if (change !== null) {
      const config = change(JSON.parse(JSON.stringify(raw.config)));
      raw = { ...raw, config, election_id: toHex(ElectionConfig.fromObj(config).electionId) };
    }
    node.raw = raw;
    node.config = ElectionConfig.fromObj(raw.config);
    node.id = raw.election_id;
    /** Fields put over the election view last (`{status: 'failed', ring_sizes: []}`): what the node says, true or not. */
    node.view = {};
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
          ...this.view,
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
