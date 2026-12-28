// A practice node: a chain that runs inside this page and nowhere else.
//
// It answers the requests of js/medivote/api.mjs the way medivote/node does,
// from a chain recorded with the real code (practice/chain.json, written by
// tools/record_practice_chain.py), and it goes on from there: a ballot cast
// here is checked, put into a new block, and that block is signed by three of
// the four practice validators, whose secret keys are in the file.  So
// everything the page verifies about the practice chain is really verified.
//
// What is only pretended is said wherever it is shown:
// * the practice trustees make a real key with real messages, but this page
//   plays all of them, so it could read every ballot, which nobody may ever be
//   able to do in a real election.  A reader can take the chair of one of them
//   (`takeChair`), and the others then wait for that one;
// * time moves when a button is pressed;
// * nothing is sent anywhere, and nothing is kept when the page is closed.
//
// Two counting rules work here, `condorcet_irv` and `irv`, for elections with
// `encrypted_ranking` ballots; that is what site/count.mjs can count.

import { precommitSignBytes } from '../js/medivote/api.mjs';
import { RankedBallot, ballotContext, decodeRanking, verifyRankedBallot } from '../js/medivote/ballot.mjs';
import { canonicalBytes, fromHex, hashObj, taggedHash, toHex } from '../js/medivote/codec.mjs';
import { ElectionConfig, MODE_ENCRYPTED_RANKING, ValidationError } from '../js/medivote/election.mjs';
import { MediVoteError } from '../js/medivote/errors.mjs';
import { Point, baseMul, hashToPoint, randomBytes, randomScalar, scalarFromHex, scalarToHex } from '../js/medivote/group.mjs';
import { concatBytes, utf8 } from '../js/medivote/hash.mjs';
import * as kem from '../js/medivote/kem.mjs';
import { VoterKey } from '../js/medivote/keyfile.mjs';
import { merkleProof, merkleRoot } from '../js/medivote/merkle.mjs';
import { RollEntry, assignRings, rollDigest, rollKeyId, verifyPossession } from '../js/medivote/roll.mjs';
import { DkgCommitment, TrusteeSession, ceremonyResult, combineShares, commitmentHash, decodeShares, ringSeed, ringSeedBase, verifyBatch, verifyCommitment, verifyReadyProof, verifyRingSeedShare, verifyShares } from '../js/medivote/trustee.mjs';
import { Tx, ballotTx } from '../js/medivote/tx.mjs';
import { headToHeadWinner, instantRunoff, pairwiseMatrix } from './count.mjs';
import { RoleKey } from './roles.mjs';

/** Not an address that exists: `.invalid` names never do.  Requests to it are answered by this module. */
export const PRACTICE_ORIGIN = 'https' + '://practice.invalid';
export const PRACTICE_RULES = Object.freeze(['condorcet_irv', 'irv']);
const STEP_MS = 2000;
const TRUSTEE_TXS = ['dkg_precommit', 'dkg_commit', 'dkg_shares', 'dkg_ready', 'ring_seed_share', 'decrypt_share'];

const pad = (number, digits) => String(number).padStart(digits, '0');
const copy = (value) => JSON.parse(JSON.stringify(value));

class Refused extends MediVoteError {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}
const invalid = (message) => new Refused(400, 'invalid_tx', message);

export class PracticeNode {
  #state;
  #blocks;
  #validators;
  #trustees; // [{name, key: RoleKey, secret}]: the practice trustees, all played by this page
  #sessions; // election id -> Map(number of the trustee -> what they keep: the bytes, or the open TrusteeSession)
  #chairs = new Map(); // election id -> the number of the trustee whose chair the reader took
  #leaves = null;
  #txs = new Map();
  #explanations;
  #voters;

  /** From the parsed practice file.  Rejects when this browser has no Ed25519. */
  static async create(data) {
    if (data?.format !== 'medivote-practice-chain' || data.version !== 1) throw new MediVoteError('not a practice chain');
    const node = new PracticeNode();
    node.genesis = data.genesis;
    node.genesisBytes = canonicalBytes(data.genesis);
    node.origin = PRACTICE_ORIGIN;
    node.#state = new Map(Object.entries(data.state));
    node.#blocks = data.blocks.map((block) => ({ header: block.header, commit: block.commit, txs: null, list: block.txs }));
    node.#explanations = new Map(Object.entries(data.explanations));
    node.#sessions = new Map(Object.entries(data.secrets.sessions).map(([id, kept]) => [id, new Map(kept.map((hex, i) => [i + 1, fromHex(hex)]))]));
    node.#voters = new Map(Object.entries(data.secrets.voters).map(([id, keys]) => [id, [...keys]]));
    node.notes = new Map(data.elections.map((item) => [item.id, item.note]));
    node.slugs = new Map(data.elections.map((item) => [item.slug, item.id]));
    node.trustees = data.secrets.trustees.map(({ name, sign_key, transport_key }) => ({ name, sign_key, transport_key })); // the public part
    node.#trustees = await Promise.all(data.secrets.trustees.map(async (item) => ({ name: item.name, key: await RoleKey.fromSeed('trustee-sign', fromHex(item.seed)), secret: scalarFromHex(item.transport_secret) })));
    node.#validators = await Promise.all(data.validators.map(async (item) => ({ publicHex: item.public_key, key: await importSeed(item.seed) })));
    node.admin = await RoleKey.fromSeed('admin', fromHex(data.secrets.admin));
    node.registrar = await RoleKey.fromSeed('registrar', fromHex(data.secrets.registrar));
    return node;
  }

  get height() {
    return this.#blocks.length;
  }

  get timeMs() {
    return this.#blocks[this.#blocks.length - 1].header.time_ms;
  }

  // -- state and blocks -------------------------------------------------------------------

  #tree() {
    if (this.#leaves === null) {
      const keys = [...this.#state.keys()].sort();
      this.#leaves = { keys, leaves: keys.map((key) => concatBytes(utf8('['), canonicalBytes(key), utf8(','), canonicalBytes(this.#state.get(key)), utf8(']'))) };
    }
    return this.#leaves;
  }

  /** Carry out `change` on the state, then write and sign the block that holds `txs`. */
  async #commit(txs, timeMs = this.timeMs + STEP_MS) {
    this.#leaves = null;
    const last = this.#blocks[this.#blocks.length - 1];
    const height = this.height + 1;
    const header = {
      chain_id: this.genesis.chain_id,
      height,
      last_commit_hash: toHex(taggedHash('medivote/block/commit', utf8('commit'), canonicalBytes(last.commit))),
      prev_hash: toHex(hashObj('medivote/block/header', last.header)),
      proposer: this.#validators[height % this.#validators.length].publicHex,
      state_root: toHex(merkleRoot(this.#tree().leaves)),
      time_ms: timeMs,
      tx_root: toHex(merkleRoot(txs.map((tx) => tx.encode()))),
      validators_hash: last.header.validators_hash,
    };
    const hash = hashObj('medivote/block/header', header);
    const digest = taggedHash('medivote/sig/consensus/vote', precommitSignBytes(header.chain_id, height, 0, hash));
    const signatures = [];
    for (const validator of this.#validators.slice(1)) {
      signatures.push({ signature: toHex(new Uint8Array(await globalThis.crypto.subtle.sign({ name: 'Ed25519' }, validator.key, digest))), validator: validator.publicHex });
    }
    signatures.sort((a, b) => (a.validator < b.validator ? -1 : 1));
    this.#blocks.push({ header, commit: { block_hash: toHex(hash), height, round: 0, signatures }, txs, list: txs.map((tx) => ({ tx_id: toHex(tx.txId), type: tx.type })) });
    txs.forEach((tx, index) => this.#txs.set(toHex(tx.txId), { height, index }));
  }

  #get(id, name) {
    return this.#state.get(`election/${id}/${name}`);
  }

  #set(id, name, value) {
    this.#state.set(`election/${id}/${name}`, value);
  }

  #load(id) {
    const meta = this.#get(id, 'meta');
    if (meta === undefined) throw invalid('unknown election');
    return { config: ElectionConfig.fromObj(this.#get(id, 'config')), meta: copy(meta) };
  }

  static #ready(meta) {
    return meta.dkg_complete && meta.roll_sealed && meta.ring_count > 0;
  }

  #status(config, meta, timeMs = this.timeMs) {
    if (meta.status !== 'setup') return meta.status;
    const ready = PracticeNode.#ready(meta);
    if (timeMs < config.opensAtMs) return ready ? 'ready' : 'setup';
    if (!ready) return 'failed';
    return timeMs < config.closesAtMs ? 'open' : 'closed';
  }

  statusOf(id) {
    const { config, meta } = this.#load(id);
    return this.#status(config, meta);
  }

  // -- transactions -------------------------------------------------------------------------

  async #submit(body) {
    let tx;
    try {
      tx = Tx.decode(fromHex(body.tx));
    } catch (error) {
      throw invalid('the transaction does not decode');
    }
    if (tx.chainId !== this.genesis.chain_id) throw invalid('the transaction is for another chain');
    const payload = copy(tx.payload);
    if (tx.type === 'ballot_cast') {
      if (tx.isSigned) throw invalid('a ballot_cast transaction must not be signed');
      this.#castBallot(tx, payload);
    } else {
      if (!tx.isSigned || !(await signatureValid(tx))) throw invalid('the transaction is not signed');
      const signer = toHex(tx.signer);
      if (tx.type === 'election_create') this.#create(payload, signer);
      else if (tx.type === 'roll_add') this.#rollAdd(payload, signer);
      else if (tx.type === 'roll_seal') this.#rollSeal(payload, signer);
      else if (TRUSTEE_TXS.includes(tx.type)) this.#trusteeTx(tx.type, payload, signer);
      else throw invalid('the practice node does not take this kind of transaction');
    }
    await this.#commit([tx]);
    if (tx.type === 'decrypt_share') await this.#finish(payload.election_id);
    return { content_id: toHex(tx.contentId), tx_id: toHex(tx.txId) };
  }

  #castBallot(tx, payload) {
    const id = payload.election_id;
    const { config, meta } = this.#load(id);
    if (this.#status(config, meta) !== 'open') throw invalid('the election is not open');
    if (config.ballotMode !== MODE_ENCRYPTED_RANKING) throw invalid('the practice node only takes encrypted_ranking ballots');
    const image = payload.ballot?.signature?.key_image;
    if (this.#get(id, `image/${image}`) !== undefined) throw invalid('this key has already voted');
    const ballot = RankedBallot.fromObj(payload.ballot, config);
    const members = this.#get(id, `ring/${pad(ballot.ringIndex, 8)}`);
    if (members === undefined) throw invalid('the ballot names a ring the election does not have');
    const key = Point.fromHex(this.#get(id, 'key').election_key);
    if (!verifyRankedBallot(config, key, members.map((hex) => Point.fromHex(hex)), ballot)) throw invalid('the ballot does not verify');
    const index = meta.ballots;
    const obj = ballot.toObj();
    this.#set(id, `ballot/${pad(index, 8)}`, obj);
    this.#set(id, `ballot_tx/${pad(index, 8)}`, toHex(tx.txId));
    this.#set(id, `image/${image}`, index);
    const bases = [...(this.#get(id, 'bases/000000') ?? [null]), obj.box.ephemeral];
    this.#set(id, 'bases/000000', bases);
    meta.ballots = index + 1;
    meta.ballot_digest = toHex(taggedHash('medivote/election/ballot-digest', fromHex(meta.ballot_digest), canonicalBytes(obj)));
    this.#set(id, 'meta', meta);
  }

  #create(payload, signer) {
    if (!this.genesis.admins.includes(signer)) throw invalid('only an administrator may create an election');
    const config = ElectionConfig.fromObj(payload.config);
    if (config.chainId !== this.genesis.chain_id) throw invalid('the election is defined for another chain');
    if (config.ballotMode !== MODE_ENCRYPTED_RANKING || !PRACTICE_RULES.includes(config.tallyRule)) {
      throw invalid('the practice node can only count published rankings, by the head-to-head rule with an instant runoff or by instant runoff');
    }
    if (config.opensAtMs <= this.timeMs) throw invalid('an election must open after the block that creates it');
    const id = toHex(config.electionId);
    if (this.#get(id, 'config') !== undefined) throw invalid('this election already exists');
    const height = this.height + 1;
    const limits = [...this.#state.entries()].find(([key]) => key.endsWith('/meta'))[1].deadlines;
    this.#set(id, 'config', config.toObj());
    this.#set(id, 'meta', {
      ballot_digest: toHex(taggedHash('medivote/election/ballot-digest', fromHex(id))),
      ballots: 0, batches: 0, closed_height: null, combined: 0, created_height: height, created_time_ms: this.timeMs + STEP_MS,
      deadlines: copy(limits), dkg_commits: 0, dkg_complete: false, dkg_hashes: 0, dkg_ready: 0, dkg_shares: 0, failure: null,
      finished_height: null, positions: 0, ring_count: 0, ring_seed: null, ring_seed_shares: 0, roll_count: 0, roll_digest: null,
      roll_sealed: false, seed_start_height: null, status: 'setup',
    });
    this.#state.set(`index/election/${id}`, height);
    this.#state.set(`index/active/${id}`, height);
    this.notes.set(id, 'You made this one.');
  }

  #setupStep(payload, signer) {
    const id = payload.election_id;
    const { config, meta } = this.#load(id);
    if (signer !== toHex(config.registrar)) throw invalid('the signer is not the registrar of this election');
    if (meta.status !== 'setup' || this.timeMs >= config.opensAtMs) throw invalid('the setup phase ended at the election\'s opening time');
    return { id, config, meta };
  }

  #rollAdd(payload, signer) {
    const { id, config, meta } = this.#setupStep(payload, signer);
    if (meta.roll_sealed) throw invalid('the roll is sealed');
    const seen = new Set();
    const add = [];
    for (const raw of payload.entries) {
      const entry = RollEntry.fromObj(raw);
      const name = toHex(rollKeyId(entry.public));
      if (seen.has(name) || this.#get(id, `roll/${name}`) !== undefined) throw invalid('a key is already on the roll');
      if (!verifyPossession(entry.public, entry.proof, config.electionId)) throw invalid('a proof of possession does not verify');
      seen.add(name);
      add.push([name, entry.public.toHex()]);
    }
    for (const [name, hex] of add) this.#set(id, `roll/${name}`, hex);
    meta.roll_count += add.length;
    this.#set(id, 'meta', meta);
  }

  #rollSeal(payload, signer) {
    const { id, meta } = this.#setupStep(payload, signer);
    if (meta.roll_sealed) throw invalid('the roll is already sealed');
    if (payload.count !== meta.roll_count) throw invalid('the count does not match the roll on the chain');
    if (meta.roll_count < 2) throw invalid('a roll needs at least 2 voters');
    const digest = toHex(rollDigest(this.#rollKeys(id).map((hex) => Point.fromHex(hex))));
    if (payload.digest !== digest) throw invalid('the digest does not match the roll on the chain');
    meta.roll_sealed = true;
    meta.roll_digest = digest;
    if (meta.dkg_complete) meta.seed_start_height = this.height + 1;
    this.#set(id, 'meta', meta);
  }

  #rollKeys(id) {
    const prefix = `election/${id}/roll/`;
    return [...this.#state.keys()].filter((key) => key.startsWith(prefix)).sort().map((key) => this.#state.get(key));
  }

  // -- the trustees' transactions, judged as medivote/election/handlers.py judges them --------------

  #trusteeTx(type, payload, signer) {
    const id = payload.election_id;
    const { config, meta } = this.#load(id);
    const eid = config.electionId;
    const n = config.trustees.length;
    const index = config.trustees.findIndex((trustee) => toHex(trustee.signKey) === signer) + 1;
    if (index === 0) throw invalid('the signer is not a trustee of this election');
    const own = pad(index, 2);
    const once = (name) => {
      if (this.#get(id, `${name}/${own}`) !== undefined) throw invalid('this trustee has already done this step');
    };
    const need = (holds, message) => {
      if (!holds) throw invalid(message);
    };
    if (type !== 'decrypt_share') need(meta.status === 'setup' && this.timeMs < config.opensAtMs, 'the setup phase ended at the election\'s opening time');
    if (type.startsWith('dkg_')) need(!meta.dkg_complete, 'the key ceremony is already complete');
    const transportKeys = config.trustees.map((trustee) => trustee.transportKey);
    const pending = () => this.#get(id, 'dkg/keys').verification_keys.map((hex) => Point.fromHex(hex));

    if (type === 'dkg_precommit') {
      once('dkg/hash');
      fromHex(payload.commitment_hash, 32);
      this.#set(id, `dkg/hash/${own}`, payload.commitment_hash);
      meta.dkg_hashes += 1;
    } else if (type === 'dkg_commit') {
      once('dkg/commit');
      need(meta.dkg_hashes === n, 'every trustee\'s commitment hash must be on the chain first');
      const commitment = DkgCommitment.fromObj(payload.commitment);
      need(commitment.index === index, 'a trustee may only publish its own commitment');
      need(toHex(commitmentHash(eid, commitment, fromHex(payload.salt, 32))) === this.#get(id, `dkg/hash/${own}`), 'the commitment does not open the hash this trustee published');
      need(verifyCommitment(eid, config.threshold, n, commitment), 'the DKG commitment does not verify');
      this.#set(id, `dkg/commit/${own}`, commitment.toObj());
      this.#set(id, `dkg/salt/${own}`, payload.salt);
      meta.dkg_commits += 1;
      if (meta.dkg_commits === n) {
        const { electionKey, verificationKeys } = ceremonyResult(eid, config.threshold, n, this.#commitments(id, n));
        this.#set(id, 'dkg/keys', { election_key: electionKey.toHex(), verification_keys: verificationKeys.map((key) => key.toHex()) });
      }
    } else if (type === 'dkg_shares') {
      once('dkg/shares');
      need(this.#get(id, `dkg/commit/${own}`) !== undefined, 'the trustee must publish its commitment before its shares');
      const shares = decodeShares(payload.shares);
      need(shares.dealer === index && verifyShares(eid, transportKeys, shares), 'the DKG shares message does not verify');
      this.#set(id, `dkg/shares/${own}`, payload.shares);
      meta.dkg_shares += 1;
    } else if (type === 'dkg_ready') {
      once('dkg/ready');
      need(meta.dkg_commits === n && meta.dkg_shares === n, 'every trustee\'s commitment and shares must be on the chain first');
      need(payload.proof?.index === index && verifyReadyProof(eid, pending(), payload.proof), 'the proof that the trustee holds its share does not verify');
      this.#set(id, `dkg/ready/${own}`, this.height + 1);
      this.#set(id, `dkg/proof/${own}`, payload.proof);
      meta.dkg_ready += 1;
      if (meta.dkg_ready === n) {
        this.#set(id, 'key', copy(this.#get(id, 'dkg/keys')));
        meta.dkg_complete = true;
        if (meta.roll_sealed) meta.seed_start_height = this.height + 1;
      }
    } else if (type === 'ring_seed_share') {
      once('seed/share');
      need(meta.dkg_complete && meta.roll_sealed && meta.ring_seed === null, 'the ring seed needs a complete key ceremony and a sealed roll');
      const digest = fromHex(meta.roll_digest);
      need(payload.partial?.index === index && verifyRingSeedShare(eid, digest, pending(), payload.partial), 'the part of the ring seed does not verify');
      this.#set(id, `seed/share/${own}`, payload.partial);
      meta.ring_seed_shares += 1;
      if (meta.ring_seed_shares === config.threshold) this.#makeGroups(id, config, meta);
    } else {
      need(meta.status === 'closed', 'decryption shares are accepted only while the election is closed');
      this.#decryptShare(id, config, meta, index, payload.batch, pending());
    }
    this.#set(id, 'meta', meta);
  }

  #commitments(id, n) {
    return Array.from({ length: n }, (_, i) => DkgCommitment.fromObj(this.#get(id, `dkg/commit/${pad(i + 1, 2)}`)));
  }

  #makeGroups(id, config, meta) {
    const partials = config.trustees.map((_, i) => this.#get(id, `seed/share/${pad(i + 1, 2)}`)).filter((item) => item !== undefined);
    const { seed, point } = ringSeed(config.electionId, config.threshold, partials);
    const rings = assignRings(config.electionId, this.#rollKeys(id).map((hex) => Point.fromHex(hex)), config.ringSize, seed);
    rings.forEach((ring, index) => this.#set(id, `ring/${pad(index, 8)}`, ring.map((key) => key.toHex())));
    this.#set(id, 'rings', rings.map((ring) => ring.length));
    this.#set(id, 'seed', { base: ringSeedBase(config.electionId, fromHex(meta.roll_digest)).toHex(), height: this.height + 1, point: point.toHex(), seed: toHex(seed), used: partials.map((item) => item.index) });
    Object.assign(meta, { ring_count: rings.length, ring_seed: toHex(seed) });
  }

  #decryptShare(id, config, meta, index, batch, keys) {
    const bases = this.#get(id, 'bases/000000'); // a practice election never has more than one list of 512
    const cover = this.#get(id, `cover/${pad(index, 2)}/000000`) ?? '0'.repeat(meta.positions);
    const first = batch?.first_position;
    const end = first + batch?.points?.length;
    if (!Number.isSafeInteger(first) || first < 0 || !(end <= meta.positions)) throw invalid('the batch covers positions the election does not have');
    if (cover.slice(first, end).includes('1')) throw invalid('this trustee has already covered one of these positions');
    if (batch.trustee !== index || verifyBatch(config.electionId, keys[index - 1], bases.slice(first, end).map((hex) => Point.fromHex(hex)), batch) === null) throw invalid('the decryption batch does not verify');
    const sequence = meta.batches;
    this.#set(id, `batch/${pad(sequence, 8)}`, batch);
    this.#set(id, `cover/${pad(index, 2)}/000000`, cover.slice(0, first) + '1'.repeat(end - first) + cover.slice(end));
    meta.batches += 1;
    const blank = (make) => Array.from({ length: meta.positions }, make);
    const record = copy(this.#get(id, 'dec/000000') ?? { combined: blank(() => null), opened: blank(() => null), used: blank(() => []) });
    for (let position = first; position < end; position++) {
      const used = record.used[position];
      if (used.length >= config.threshold) continue;
      used.push(sequence);
      if (used.length < config.threshold) continue;
      const parts = used.map((number) => this.#get(id, `batch/${pad(number, 8)}`)).map((item) => [item.trustee, [Point.fromHex(item.points[position - item.first_position])]]);
      record.combined[position] = combineShares(config.threshold, new Map(parts))[0].toHex();
      meta.combined += 1;
    }
    this.#set(id, 'dec/000000', record);
  }

  /** What follows by itself once every position is opened: read the rankings and count them. */
  async #finish(id) {
    const { config, meta } = this.#load(id);
    if (meta.status !== 'closed' || meta.combined < meta.positions) return;
    const record = copy(this.#get(id, 'dec/000000'));
    const key = Point.fromHex(this.#get(id, 'key').election_key);
    for (let index = 0; index < meta.ballots; index++) {
      const ballot = RankedBallot.fromObj(copy(this.#get(id, `ballot/${pad(index, 8)}`)), config);
      let ranking = null;
      try {
        ranking = decodeRanking(await kem.openWithSharedPoint(key, Point.fromHex(record.combined[index + 1]), ballot.box, ballotContext(ballot.electionId, ballot.keyImage)), config);
      } catch (error) {
        if (!(error instanceof MediVoteError)) throw error;
      }
      record.opened[index + 1] = ranking ?? false;
    }
    this.#set(id, 'dec/000000', record);
    const seed = toHex(taggedHash('medivote/election/tie-seed', config.electionId, Point.fromHex(record.combined[0]).toBytes()));
    this.#set(id, 'result', practiceResult(config, record.opened.filter(Array.isArray), meta.ballots, seed));
    Object.assign(meta, { status: 'tallied', finished_height: this.height + 1 });
    this.#set(id, 'meta', meta);
    this.#state.delete(`index/active/${id}`);
    await this.#commit([]);
  }

  // -- what only a practice chain can do -------------------------------------------------------

  /** The practice trustees of this election: `[{index, name, taken}]`; a trustee the reader wrote in is not one. */
  practiceTrustees(id) {
    const { config } = this.#load(id);
    return config.trustees.flatMap((trustee, i) => (this.#playerOf(trustee) === undefined ? [] : [{ index: i + 1, name: trustee.name, taken: this.#chairs.get(id) === i + 1 }]));
  }

  #playerOf(trustee) {
    return this.#trustees.find((player) => player.key.publicHex === toHex(trustee.signKey) && baseMul(player.secret).equals(trustee.transportKey));
  }

  /** Take the chair of a practice trustee: `{signKey, transportSecret, kept}`.  The others then leave room for them. */
  takeChair(id, index) {
    const player = this.#playerOf(this.#load(id).config.trustees[index - 1]);
    if (player === undefined) throw new MediVoteError('This is not one of the practice trustees.');
    this.#chairs.set(id, index);
    // Nothing of this trustee is on the chain yet: the reader starts at the beginning, with a file of their own.
    if (this.#get(id, `dkg/hash/${pad(index, 2)}`) === undefined) this.#sessions.get(id)?.delete(index);
    const kept = this.#sessions.get(id)?.get(index);
    return { signKey: player.key, transportSecret: player.secret, kept: kept instanceof TrusteeSession ? kept.exportSecret() : (kept ?? null) };
  }

  /** Leave it again; `kept` is what the trustee has to keep, so that the pretend one can go on. */
  leaveChair(id, index, kept = null) {
    if (this.#chairs.get(id) !== index) return;
    this.#chairs.delete(id);
    if (kept !== null) this.#keep(id, index, kept);
  }

  #keep(id, index, kept) {
    if (!this.#sessions.has(id)) this.#sessions.set(id, new Map());
    this.#sessions.get(id).set(index, kept);
  }

  /** What `player` keeps for this election, or `null` when the reader made that and has it. */
  #sessionOf(id, config, index, player) {
    let kept = this.#sessions.get(id)?.get(index);
    if (kept instanceof TrusteeSession) return kept;
    const seat = [config.electionId, config.threshold, config.trustees.map((trustee) => trustee.transportKey), index, player.secret];
    if (kept === undefined) {
      if (this.#get(id, `dkg/hash/${pad(index, 2)}`) !== undefined) return null;
      kept = new TrusteeSession(...seat);
    } else kept = TrusteeSession.restore(...seat, kept);
    this.#keep(id, index, kept);
    return kept;
  }

  /** What the pretend trustees send next: `{what, turns}`, each turn a step of one of them.  `turns` is empty while they wait. */
  #due(id) {
    const { config, meta } = this.#load(id);
    const status = this.#status(config, meta);
    const n = config.trustees.length;
    const chair = this.#chairs.get(id) ?? null;
    const has = (name, index) => this.#get(id, `${name}/${pad(index, 2)}`) !== undefined;
    const players = config.trustees
      .map((trustee, i) => ({ index: i + 1, player: this.#playerOf(trustee) }))
      .filter(({ index, player }) => player !== undefined && index !== chair)
      .map((seat) => ({ ...seat, session: this.#sessionOf(id, config, seat.index, seat.player) }))
      .filter(({ session }) => session !== null);
    const without = (name) => players.filter(({ index }) => !has(name, index));
    // Where only some are needed, the reader's own part is waited for.
    const some = (name, done) => without(name).slice(0, Math.max(0, config.threshold - done - (chair !== null && !has(name, chair) ? 1 : 0)));
    const turn = (type, make) => ({ index, player, session }) => async () => player.key.signTx(config.chainId, type, { ...(await make(session, index)), election_id: id });
    const received = async (session) => {
      if (session.hasShare) return session;
      const messages = config.trustees.map((_, i) => decodeShares(this.#get(id, `dkg/shares/${pad(i + 1, 2)}`)));
      if ((await session.receive(this.#commitments(id, n), messages)).length > 0) throw new MediVoteError('A practice trustee found a bad piece.');
      return session;
    };
    if (status === 'setup' && !meta.dkg_complete) {
      const steps = [
        [meta.dkg_hashes, 'dkg/hash', 'dkg_precommit', (session) => ({ commitment_hash: toHex(session.commitHash) })],
        [meta.dkg_commits, 'dkg/commit', 'dkg_commit', (session) => ({ commitment: session.commitment.toObj(), salt: toHex(session.commitSalt) })],
        [meta.dkg_shares, 'dkg/shares', 'dkg_shares', async (session) => ({ shares: await session.shares() })],
        [meta.dkg_ready, 'dkg/ready', 'dkg_ready', async (session) => ({ proof: (await received(session)).readyProof() })],
      ];
      const [, name, type, make] = steps.find(([done]) => done < n);
      return { what: 'key', turns: without(name).map(turn(type, make)) };
    }
    if (status === 'setup' && meta.roll_sealed && meta.ring_count === 0) {
      return { what: 'groups', turns: some('seed/share', meta.ring_seed_shares).map(turn('ring_seed_share', async (session) => ({ partial: (await received(session)).ringSeedShare(fromHex(meta.roll_digest)) }))) };
    }
    if (status === 'closed') {
      const covered = config.trustees.filter((_, i) => this.#get(id, `cover/${pad(i + 1, 2)}/000000`) !== undefined).length;
      const free = players.filter(({ index }) => this.#get(id, `cover/${pad(index, 2)}/000000`) === undefined);
      const room = chair !== null && this.#get(id, `cover/${pad(chair, 2)}/000000`) === undefined ? 1 : 0;
      const bases = this.#get(id, 'bases/000000').map((hex) => Point.fromHex(hex));
      return { what: 'count', turns: free.slice(0, Math.max(0, config.threshold - covered - room)).map(turn('decrypt_share', async (session) => ({ batch: (await received(session)).decryptionBatch(0, bases) }))) };
    }
    return { what: null, turns: [] };
  }

  /** What the pretend trustees can do now for this election: 'key', 'groups', 'count' or `null`. */
  trusteesCan(id) {
    const { what, turns } = this.#due(id);
    return turns.length > 0 ? what : null;
  }

  /** The pretend trustees do what they can of the key, the groups or the count, one block for each round. */
  async trusteesAct(id) {
    const what = this.trusteesCan(id);
    for (let due = this.#due(id); due.what === what && due.turns.length > 0; due = this.#due(id)) {
      const txs = [];
      for (const make of due.turns) {
        const tx = await make();
        this.#trusteeTx(tx.type, copy(tx.payload), toHex(tx.signer));
        txs.push(tx);
      }
      await this.#commit(txs);
      if (what === 'count') await this.#finish(id);
    }
    return what;
  }

  /** Move the practice clock to the opening time of this election.  Other elections see the same clock. */
  async skipToOpening(id) {
    const { config, meta } = this.#load(id);
    if (this.#status(config, meta) !== 'ready') throw new MediVoteError('This election is not ready to open yet.');
    await this.#passTime(config.opensAtMs);
  }

  /** What the end of a block does on a real chain, for a block with this time. */
  async #passTime(timeMs) {
    for (const key of [...this.#state.keys()].filter((name) => name.startsWith('index/active/'))) {
      const id = key.slice('index/active/'.length);
      const { config, meta } = this.#load(id);
      const now = this.#status(config, meta, timeMs);
      if (now === 'failed' && meta.status === 'setup') {
        Object.assign(meta, { status: 'failed', failure: { reason: 'not_ready' }, finished_height: this.height + 1 });
        this.#set(id, 'meta', meta);
        this.#state.delete(key);
      } else if (now === 'closed' && meta.status === 'setup') {
        this.#closeState(id, config, meta);
      }
    }
    await this.#commit([], Math.max(timeMs, this.timeMs + STEP_MS));
  }

  /** Close an open practice election early.  A real one closes at its time and not before. */
  async closeNow(id) {
    const { config, meta } = this.#load(id);
    if (this.#status(config, meta) !== 'open') throw new MediVoteError('This election is not open.');
    this.#closeState(id, config, meta);
    await this.#commit([]);
  }

  #closeState(id, config, meta) {
    const height = this.height + 1;
    meta.closed_height = height;
    if (meta.ballots === 0) {
      const zero = pairwiseMatrix([], config.nCandidates);
      this.#set(id, 'result', { ballots: 0, condorcet_winner: null, counted: 0, irv_winner: null, mode: config.ballotMode, note: 'no ballots were cast', pairwise: zero, rule: config.tallyRule, spoiled: 0, tally: null, tie_seed: null, winner: null, winners_differ: false });
      Object.assign(meta, { status: 'tallied', finished_height: height });
      this.#state.delete(`index/active/${id}`);
    } else {
      const bases = [...this.#get(id, 'bases/000000')];
      bases[0] = hashToPoint('election/tie-break-base', config.electionId, fromHex(meta.ballot_digest)).toHex();
      this.#set(id, 'bases/000000', bases);
      Object.assign(meta, { status: 'closed', positions: bases.length });
    }
    this.#set(id, 'meta', meta);
  }

  /** Keys of practice voters who are on the roll of this election and have not voted: how many are left. */
  sparesFor(id) {
    return (this.#voters.get(id) ?? []).length;
  }

  /** Hand out one of them, to vote with.  It is given back with `returnVoter` if it was not used. */
  takeVoter(id) {
    const secret = this.#voters.get(id)?.shift();
    return secret === undefined ? null : { secret, key: new VoterKey(scalarFromHex(secret)) };
  }

  returnVoter(id, secret) {
    const keys = this.#voters.get(id);
    if (!keys || keys.includes(secret)) return;
    const image = new VoterKey(scalarFromHex(secret)).keyImage(fromHex(id)).toHex();
    if (this.#get(id, `image/${image}`) === undefined) keys.unshift(secret);
  }

  /** `count` new pretend voters for an election being set up: their registration lines, and their keys kept here. */
  pretendVoters(id, count) {
    const { config } = this.#load(id);
    const lines = [];
    const keys = this.#voters.get(id) ?? [];
    for (let i = 0; i < count; i++) {
      const secret = scalarToHex(randomScalar());
      keys.push(secret);
      lines.push(new VoterKey(scalarFromHex(secret)).registrationLine(config.electionId));
    }
    this.#voters.set(id, keys);
    return lines;
  }

  /** One pretend voter casts a made-up ballot.  Leaves the last spare key for the person trying this out. */
  async pretendBallot(id) {
    const { config, meta } = this.#load(id);
    if (this.#status(config, meta) !== 'open' || this.sparesFor(id) < 2) return false;
    const secret = this.#voters.get(id).pop();
    const rings = this.#get(id, 'rings').map((_, index) => this.#get(id, `ring/${pad(index, 8)}`).map((hex) => Point.fromHex(hex)));
    const start = randomBytes(1)[0] % config.nCandidates; // a favorite, and then outwards from it along the list
    const ranking = Array.from({ length: config.nCandidates }, (_, i) => i).sort((a, b) => Math.abs(a - start) - Math.abs(b - start) || a - b);
    const ballot = await new VoterKey(scalarFromHex(secret)).castBallot(config, Point.fromHex(this.#get(id, 'key').election_key), rings, ranking);
    const tx = ballotTx(config.chainId, ballot.toObj());
    this.#castBallot(tx, copy(tx.payload));
    await this.#commit([tx]);
    return true;
  }

  // -- views, as medivote/election/queries.py gives them --------------------------------------------

  #summary(id) {
    const { config, meta } = this.#load(id);
    const limits = meta.deadlines;
    return {
      ballot_count: meta.ballots,
      ceremony_complete: meta.dkg_complete,
      ceremony_hashes: meta.dkg_hashes,
      closed_height: meta.closed_height,
      config: this.#get(id, 'config'),
      created_height: meta.created_height,
      deadline_blocks: limits,
      deadlines: {
        ceremony: meta.status === 'setup' && !meta.dkg_complete ? meta.created_height + limits.ceremony : null,
        decryption: meta.status === 'closed' && meta.closed_height !== null ? meta.closed_height + limits.decryption : null,
        ring_seed: meta.status === 'setup' && meta.seed_start_height !== null && meta.ring_seed === null ? meta.seed_start_height + limits.ring_seed : null,
      },
      decryption: { combined: meta.combined, positions: meta.positions },
      election_id: id,
      election_key: this.#get(id, 'key')?.election_key ?? null,
      failure: meta.failure,
      finished_height: meta.finished_height,
      result: this.#get(id, 'result') ?? null,
      ring_seed: meta.ring_seed,
      ring_seed_shares: meta.ring_seed_shares,
      ring_sizes: this.#get(id, 'rings') ?? [],
      roll_count: meta.roll_count,
      roll_digest: meta.roll_sealed ? meta.roll_digest : null,
      roll_sealed: meta.roll_sealed,
      status: this.#status(config, meta),
      stored_status: meta.status,
    };
  }

  #elections() {
    const prefix = 'index/election/';
    return [...this.#state.keys()]
      .filter((key) => key.startsWith(prefix))
      .map((key) => this.#summary(key.slice(prefix.length)))
      .map((item) => ({
        ballot_count: item.ballot_count,
        ballot_mode: item.config.ballot_mode,
        closes_at_ms: item.config.closes_at_ms,
        created_height: item.created_height,
        election_id: item.election_id,
        opens_at_ms: item.config.opens_at_ms,
        status: item.status,
        stored_status: item.stored_status,
        tally_rule: item.config.tally_rule,
        title: item.config.title,
      }))
      .sort((a, b) => a.created_height - b.created_height || (a.election_id < b.election_id ? -1 : 1));
  }

  #ceremony(id) {
    const { config, meta } = this.#load(id);
    const key = this.#get(id, 'key') ?? null;
    const pending = this.#get(id, 'dkg/keys') ?? null;
    return {
      commitments: meta.dkg_commits,
      complaint: this.#get(id, 'dkg/complaint') ?? null,
      complete: meta.dkg_complete,
      election_id: id,
      election_key: key?.election_key ?? null,
      failure: meta.failure,
      hashes: meta.dkg_hashes,
      pending_election_key: pending?.election_key ?? null,
      ready: meta.dkg_ready,
      shares: meta.dkg_shares,
      threshold: config.threshold,
      trustees: this.#get(id, 'config').trustees.map((trustee, i) => {
        const name = pad(i + 1, 2);
        const readyHeight = this.#get(id, `dkg/ready/${name}`) ?? null;
        return {
          ...trustee,
          commitment: this.#get(id, `dkg/commit/${name}`) ?? null,
          commitment_hash: this.#get(id, `dkg/hash/${name}`) ?? null,
          index: i + 1,
          pending_verification_key: pending?.verification_keys[i] ?? null,
          ready: readyHeight !== null,
          ready_height: readyHeight,
          ready_proof: this.#get(id, `dkg/proof/${name}`) ?? null,
          salt: this.#get(id, `dkg/salt/${name}`) ?? null,
          shares: this.#get(id, `dkg/shares/${name}`) ?? null,
          verification_key: key?.verification_keys[i] ?? null,
        };
      }),
    };
  }

  #roll(id) {
    const { config, meta } = this.#load(id);
    const keys = this.#rollKeys(id);
    const sizes = this.#get(id, 'rings') ?? [];
    const seed = this.#get(id, 'seed') ?? null;
    return {
      count: meta.roll_count,
      digest: meta.roll_sealed ? meta.roll_digest : toHex(rollDigest(keys.map((hex) => Point.fromHex(hex)))),
      election_id: id,
      keys,
      ring_seed: meta.ring_seed,
      ring_seed_height: seed?.height ?? null,
      ring_seed_point: seed?.point ?? null,
      ring_seed_shares: config.trustees.map((_, i) => this.#get(id, `seed/share/${pad(i + 1, 2)}`)).filter((item) => item !== undefined),
      ring_seed_used: seed?.used ?? [],
      ring_size: config.ringSize,
      ring_sizes: sizes,
      rings: sizes.map((_, index) => this.#get(id, `ring/${pad(index, 8)}`)),
      sealed: meta.roll_sealed,
    };
  }

  #ballots(id, start, limit) {
    const { config, meta } = this.#load(id);
    const ballots = [];
    for (let index = start; index < Math.min(meta.ballots, start + limit); index++) {
      const ballot = this.#get(id, `ballot/${pad(index, 8)}`);
      ballots.push({ ballot, index, key_image: ballot.signature.key_image, ring_index: ballot.ring_index, tx_id: this.#get(id, `ballot_tx/${pad(index, 8)}`) });
    }
    return { ballot_mode: config.ballotMode, ballots, count: meta.ballots, digest: meta.ballot_digest, election_id: id, start };
  }

  #decryption(id, start, limit) {
    const { config, meta } = this.#load(id);
    const batches = [];
    for (let sequence = start; sequence < Math.min(meta.batches, start + limit); sequence++) {
      const batch = this.#get(id, `batch/${pad(sequence, 8)}`);
      batches.push({ batch, count: batch.points.length, first_position: batch.first_position, sequence, trustee: batch.trustee });
    }
    return { batch_count: meta.batches, batches, combined: meta.combined, election_id: id, positions: meta.positions, start, status: meta.status, threshold: config.threshold };
  }

  #positions(id, first, limit) {
    const { config, meta } = this.#load(id);
    const positions = meta.status === 'closed' || meta.status === 'tallied' ? meta.positions : 0;
    const bases = this.#get(id, 'bases/000000');
    const record = this.#get(id, 'dec/000000') ?? null;
    const items = [];
    for (let position = first; position < Math.min(positions, first + limit); position++) {
      items.push({ base: bases[position], combined: record?.combined[position] ?? null, opened: record?.opened[position] ?? null, position, used: record?.used[position] ?? [] });
    }
    return { election_id: id, first, items, positions, threshold: config.threshold };
  }

  #result(id) {
    const { meta } = this.#load(id);
    return {
      closed_height: meta.closed_height,
      decryption_deadline_height: meta.status === 'closed' ? meta.closed_height + meta.deadlines.decryption : null,
      election_id: id,
      failure: meta.failure,
      finished_height: meta.finished_height,
      result: this.#get(id, 'result') ?? null,
      status: meta.status,
    };
  }

  // -- answering ------------------------------------------------------------------------------------

  /** Stands in for the browser's `fetch`, for requests to PRACTICE_ORIGIN only. */
  fetch = async (address, init = {}) => {
    const answer = (status, body) => ({ ok: status < 300, status, text: async () => JSON.stringify(body) });
    try {
      const url = new URL(String(address));
      if (url.origin !== PRACTICE_ORIGIN) return answer(404, { error: { code: 'not_found', message: 'not a practice address' } });
      if (init.method === 'POST' && url.pathname === '/v1/txs') return answer(200, await this.#submit(JSON.parse(init.body)));
      return answer(200, copy(this.#route(url.pathname, url.searchParams)));
    } catch (error) {
      if (error instanceof Refused) return answer(error.status, { error: { code: error.code, message: error.message } });
      if (error instanceof MediVoteError) return answer(400, { error: { code: 'invalid_tx', message: error.message } });
      throw error;
    }
  };

  #route(path, query) {
    const missing = (code = 'not_found', message = 'not found') => new Refused(404, code, message);
    const last = this.#blocks[this.#blocks.length - 1];
    if (path === '/v1/status') {
      return {
        chain_id: this.genesis.chain_id,
        genesis_hash: toHex(taggedHash('medivote/genesis', this.genesisBytes)),
        height: this.height,
        time_ms: this.timeMs,
        tip_hash: last.commit.block_hash,
        validators_hash: last.header.validators_hash,
      };
    }
    let match = /^\/v1\/blocks\/([1-9]\d*)$/.exec(path);
    if (match) {
      const block = this.#blocks[Number(match[1]) - 1];
      if (block === undefined) throw missing();
      // The recording leaves out the transactions of old blocks (they are in `list`, by id and type).
      const txs = (block.txs ?? []).map((tx) => tx.toObj());
      const body = { header: block.header, last_commit: this.#blocks[Number(match[1]) - 2]?.commit ?? null, txs };
      return { block: toHex(canonicalBytes(body)), commit: toHex(canonicalBytes(block.commit)) };
    }
    match = /^\/v1\/txs\/([0-9a-f]{64})$/.exec(path);
    if (match) {
      const where = this.#txs.get(match[1]);
      if (where === undefined) throw missing('not_found', 'no committed block holds that transaction');
      const { txs } = this.#blocks[where.height - 1];
      return { height: where.height, index: where.index, proof: merkleProof(txs.map((tx) => tx.encode()), where.index).map(toHex), tx: txs[where.index].toHex() };
    }
    if (path === '/v1/state') {
      const key = query.get('key');
      const { keys, leaves } = this.#tree();
      const index = keys.indexOf(key);
      const value = this.#state.get(key) ?? null;
      const proof = index < 0 ? null : { index, key, path: merkleProof(leaves, index).map(toHex), size: keys.length, value: toHex(canonicalBytes(value)) };
      return { height: this.height, key, proof, state_root: last.header.state_root, value };
    }
    const view = (data) => ({ data, height: this.height });
    if (path === '/v1/elections') return view(this.#elections());
    match = /^\/v1\/elections\/([0-9a-f]{64})(?:\/([a-z]+)(?:\/(\d+))?)?$/.exec(path);
    if (!match || this.#get(match[1], 'meta') === undefined) throw missing('not_found', 'the chain has no such election');
    const [, id, kind, index] = match;
    const number = (name, fallback) => Number(query.get(name) ?? fallback);
    if (kind === undefined) return view(this.#summary(id));
    if (kind === 'ceremony') return view(this.#ceremony(id));
    if (kind === 'roll') return view(this.#roll(id));
    if (kind === 'ballots') return view(this.#ballots(id, number('start', 0), number('limit', 100)));
    if (kind === 'decryption') return view(this.#decryption(id, number('start', 0), number('limit', 100)));
    if (kind === 'positions') return view(this.#positions(id, number('first', 0), number('limit', 512)));
    if (kind === 'result') return view(this.#result(id));
    if (kind === 'rings') {
      const members = this.#get(id, `ring/${pad(Number(index), 8)}`);
      if (members === undefined) throw missing('not_found', 'the chain has no such ring');
      return view({ election_id: id, index: Number(index), members });
    }
    if (kind === 'explanation') {
      const explanation = this.#explanations.get(id);
      if (explanation === undefined) throw missing('no_result', 'the election has no explanation here');
      return view(explanation);
    }
    throw missing();
  }
}

/** The result object of an election counted here, in the form of docs/TRANSACTIONS.md section 7. */
export function practiceResult(config, rankings, ballots, seedHex) {
  if (!PRACTICE_RULES.includes(config.tallyRule)) throw new ValidationError('the practice node cannot count by this rule');
  const n = config.nCandidates;
  // One fixed order for ties, from the seed; on a real chain medivote/tally/ties.py makes it, in its own way.
  const order = Array.from({ length: n }, (_, i) => i).sort((a, b) => {
    const [x, y] = [a, b].map((i) => toHex(taggedHash('medivote/practice/order', fromHex(seedHex), Uint8Array.of(i))));
    return x < y ? -1 : 1;
  });
  const pairwise = pairwiseMatrix(rankings, n);
  const condorcet = headToHeadWinner(pairwise);
  const runoff = instantRunoff(rankings, n, order);
  const tied = instantRunoff(rankings, n).undecided;
  const winner = config.tallyRule === 'condorcet_irv' ? (condorcet ?? runoff.winner) : runoff.winner;
  const out = runoff.rounds.map((round) => round.eliminated).filter((choice) => choice !== null);
  const finish = [runoff.winner, ...Array.from({ length: n }, (_, i) => i).filter((i) => i !== runoff.winner && !out.includes(i)), ...out.reverse()].filter((choice) => choice !== null);
  const ranking = winner === null ? order : [winner, ...finish.filter((choice) => choice !== winner)];
  return {
    ballots,
    condorcet_winner: condorcet,
    counted: rankings.length,
    irv_winner: runoff.winner,
    mode: config.ballotMode,
    note: null,
    pairwise,
    rule: config.tallyRule,
    spoiled: ballots - rankings.length,
    tally: {
      ballots: rankings.length,
      condorcet_winner: condorcet,
      details: { irv: { rounds: runoff.rounds } },
      irv_winner: runoff.winner,
      n_candidates: n,
      pairwise,
      ranking,
      rule: config.tallyRule,
      tie_broken: tied && (config.tallyRule === 'irv' || condorcet === null),
      winner,
    },
    tie_seed: seedHex,
    winner,
    winners_differ: condorcet !== null && runoff.winner !== null && condorcet !== runoff.winner,
  };
}

const PKCS8 = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);

async function importSeed(seedHex) {
  try {
    return await globalThis.crypto.subtle.importKey('pkcs8', concatBytes(PKCS8, fromHex(seedHex, 32)), { name: 'Ed25519' }, false, ['sign']);
  } catch (error) {
    throw new MediVoteError('Practice needs a browser that has Ed25519 signatures. Use a current version of Chrome, Edge, Firefox or Safari.');
  }
}

async function signatureValid(tx) {
  const key = await globalThis.crypto.subtle.importKey('raw', tx.signer, { name: 'Ed25519' }, false, ['verify']);
  return globalThis.crypto.subtle.verify({ name: 'Ed25519' }, key, tx.signature, taggedHash('medivote/sig/chain/tx', tx.signBytes()));
}
