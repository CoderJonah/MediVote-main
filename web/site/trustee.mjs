// What a trustee does in one election, one step at a time: the port of the
// `Trustee` of medivote/election/actors.py, which `medivote election
// trustee-step` runs.  The cryptography is js/medivote/trustee.mjs.
//
// The rules that keep a trustee safe are the same as there:
//
// * Everything a secret touches is read from the chain's state with a proof
//   under a block the validators signed (`ProvedState`).  A node can hold
//   things back.  It cannot hand over a voter's ballot as "the next thing to
//   open", nor another trustee's message with a word changed.
// * Ballots are opened only in a state at or after the block that closed the
//   election.
// * The state file exists before anything made from it is published, and one
//   election gets one: when the chain already holds this trustee's first
//   message and the file is missing, nothing goes on.
//
// The state file is the one of the command, so a trustee can change from one
// to the other between any two steps.  It has to be saved once, before the
// first step: what the command adds to it later can be worked out again from
// it and the chain.
//
// WHERE A TRUSTEE MAY OPEN THEIR KEYS (`trusteeDoor`).  Whoever serves a page
// can change it, and a changed page could keep every key opened in it.  One
// website used by all the trustees would so become the one place where the
// election key exists, which is what having trustees is meant to prevent.
// Outside practice these screens therefore take a key only when the page was
// loaded from the trustee's own computer, where their own node serves it.

import { combine } from '../js/medivote/api.mjs';
import { canonicalBytes, canonicalLoads, fromHex, hasExactKeys, toHex } from '../js/medivote/codec.mjs';
import { ElectionConfig, MODE_ENCRYPTED_RANKING, ValidationError } from '../js/medivote/election.mjs';
import { CryptoError } from '../js/medivote/errors.mjs';
import { Point, baseMul, scalarFromBytes } from '../js/medivote/group.mjs';
import { decodeKeyFile, decryptKey, encodeKeyFile, encryptKey } from '../js/medivote/keyfile.mjs';
import { DkgCommitment, MAX_BATCH, TrusteeSession, decodeShares, verifyShares } from '../js/medivote/trustee.mjs';
import { FlowError } from '../ui/session.mjs';
import { TRANSPORT_KIND } from './roles.mjs';

export const STATE_KIND = 'trustee-session';
const STATE_KEYS = ['election_id', 'index', 'session', 'shares', 'version'];
const OWN_COMPUTER = ['localhost', '127.0.0.1', '[::1]'];

const pad = (number, digits) => String(number).padStart(digits, '0');

/** May a trustee's key be opened in this page?  `'practice'`, `'own'` or `null`. */
export function trusteeDoor(site) {
  if (site.isPractice) return 'practice';
  try {
    return OWN_COMPUTER.includes(new URL(site.env.origin).hostname) ? 'own' : null;
  } catch (error) {
    return null;
  }
}

/** The committed state behind a node, every value of it proved; absence is the node's word. */
export class ProvedState {
  constructor(client, minHeight = 0) {
    this.client = client;
    this.minHeight = minHeight;
  }

  async get(key) {
    const answer = await this.client.state(key);
    const proved = answer.value !== null && combine(answer.checks) === true;
    if (!proved && answer.absent !== true) {
      const reason = (answer.checks.find((item) => item.ok !== true) ?? answer.checks[0]).detail;
      throw new FlowError(`Nothing was done with your key: what the node says could not be proved. ${reason}`);
    }
    if (answer.height === null || answer.height < this.minHeight) throw new FlowError('Nothing was done with your key: the node answered from an old state. Try again in a moment.');
    return proved ? answer.value : null;
  }
}

/** The secret of a transport key file. */
export async function openTransportKey(data, password, options = {}) {
  const obj = decodeKeyFile(data);
  if (obj.kind !== TRANSPORT_KIND) throw new CryptoError(`this is a key file of the kind "${obj.kind}", and this step needs one of the kind "${TRANSPORT_KIND}"`);
  const { secret } = await decryptKey(obj, password, options);
  try {
    const scalar = scalarFromBytes(secret);
    if (baseMul(scalar).toHex() !== obj.public) throw new CryptoError("the key file's public key does not match its secret key");
    return scalar;
  } finally {
    secret.fill(0);
  }
}

/** How many positions go into one `decrypt_share`: at most half of what a block may cost (`actors.decrypt_batch_size`). */
export function batchSize(config, workLimit) {
  const t = config.threshold;
  const fixed = 2 + Math.floor(config.trustees.length / 3) + Math.floor(config.nCandidates / 16) + 3 + 2 * t;
  const each = 5 + 4 * t + (config.ballotMode === MODE_ENCRYPTED_RANKING ? 12 : 1);
  const cost = (points) => fixed + Math.floor((points * each + 9) / 10);
  if (cost(1) > workLimit) throw new ValidationError('this chain cannot take a decryption share of this election');
  let size = MAX_BATCH;
  while (size > 1 && cost(size) > Math.floor(workLimit / 2)) size -= 1;
  return size;
}

/** The positions a trustee still owes, as `[first, count]`, cut where every trustee cuts them (`actors._cut`). */
export function owedPieces(covers, size) {
  const pieces = [];
  covers.forEach((cover, chunk) => {
    for (let start = 0; start < cover.length; start += size) {
      let first = null;
      for (let at = start; at <= Math.min(start + size, cover.length); at++) {
        const owed = at < Math.min(start + size, cover.length) && cover[at] === '0';
        if (owed && first === null) first = at;
        if (!owed && first !== null) {
          pieces.push([chunk * MAX_BATCH + first, at - first]);
          first = null;
        }
      }
    }
  });
  return pieces;
}

/** One trustee, with their keys open, in one election. */
export class TrusteeWork {
  #transportSecret;
  #signKey;
  #session = null;
  #made = null; // a session whose file was not checked yet: nothing of it is published

  /** `send(tx)` resolves to the height of the block that took it (`Site.sendAndWait`). */
  constructor({ client, idHex, chainId, workLimit, signKey, transportSecret, send }) {
    Object.assign(this, { client, idHex, chainId, workLimit, send });
    this.electionId = fromHex(idHex, 32);
    this.config = null;
    this.index = null;
    this.minHeight = 0;
    this.#signKey = signKey;
    this.#transportSecret = transportSecret;
  }

  toJSON() {
    return { election: this.idHex, index: this.index }; // never a secret
  }

  get hasSession() {
    return this.#session !== null;
  }

  #key(name) {
    return `election/${this.idHex}/${name}`;
  }

  /** Find this trustee's place in the election, from the proved definition. */
  async open() {
    const config = ElectionConfig.fromObj(await new ProvedState(this.client).get(this.#key('config')));
    if (toHex(config.electionId) !== this.idHex) throw new FlowError('The node answered with another election.');
    const at = config.trustees.findIndex((trustee) => toHex(trustee.signKey) === this.#signKey.publicHex);
    if (at < 0) throw new FlowError('This signing key does not belong to a trustee of this election.');
    if (!baseMul(this.#transportSecret).equals(config.trustees[at].transportKey)) throw new FlowError('The transport key is not the one this election names for this trustee.');
    this.config = config;
    this.index = at + 1;
    return this;
  }

  get #transportKeys() {
    return this.config.trustees.map((trustee) => trustee.transportKey);
  }

  get #label() {
    return `election ${this.idHex} trustee ${this.index}`;
  }

  // -- the state file ---------------------------------------------------------------------------

  /** Pick this trustee's secret polynomial, to be used once its file was read back.  Refused once the chain holds a first message of theirs. */
  async begin() {
    if ((await new ProvedState(this.client, this.minHeight).get(this.#key(`dkg/hash/${pad(this.index, 2)}`))) !== null) {
      throw new FlowError('You have already taken the first step in this election, so its file must not be made again. Open the one you saved.');
    }
    this.#made = new TrusteeSession(this.electionId, this.config.threshold, this.#transportKeys, this.index, this.#transportSecret);
  }

  /** The bytes of the state file, as the command writes them. */
  async stateFile(password, options = {}) {
    const record = canonicalBytes({ election_id: this.idHex, index: this.index, session: toHex((this.#made ?? this.#session).exportSecret()), shares: null, version: 1 });
    try {
      return encodeKeyFile(await encryptKey(record, password, { ...options, kind: STATE_KIND, public: this.#label }));
    } finally {
      record.fill(0);
    }
  }

  /** Take up a state file: this election's, this trustee's, and the one whose first message is on the chain. */
  async loadState(data, password, options = {}) {
    const obj = decodeKeyFile(data);
    if (obj.kind !== STATE_KIND) throw new CryptoError(`this is a key file of the kind "${obj.kind}", and this step needs the trustee's election file`);
    if (obj.public !== this.#label) throw new FlowError('This election file belongs to another election or to another trustee.');
    const { secret } = await decryptKey(obj, password, options);
    let record;
    try {
      record = canonicalLoads(secret);
    } finally {
      secret.fill(0);
    }
    if (!hasExactKeys(record, STATE_KEYS) || record.version !== 1 || record.election_id !== this.idHex || record.index !== this.index) throw new FlowError('This election file is not one this page can read.');
    this.useSession(fromHex(record.session));
  }

  /** The same from the bytes of the session itself; only the practice trustees' lie open. */
  useSession(blob) {
    const session = TrusteeSession.restore(this.electionId, this.config.threshold, this.#transportKeys, this.index, this.#transportSecret, blob);
    // A file read back must be the one just made, or it is no backup of it.
    if (this.#made !== null && toHex(this.#made.commitHash) !== toHex(session.commitHash)) throw new FlowError('This is an election file of yours, but not the one that was just made.');
    this.#session = session;
    this.#made = null;
  }

  /** Go on with the session just made although nobody has read its file back.  For practice. */
  useUnchecked() {
    if (this.#made === null) return;
    this.#session = this.#made;
    this.#made = null;
  }

  /** For the practice node, which goes on for a trustee whose chair is left. */
  handBack() {
    return this.#session === null ? null : this.#session.exportSecret();
  }

  // -- what is next -----------------------------------------------------------------------------------

  /**
   * What this trustee owes now, from proved state: `{step, mine, ...}`.
   * `step` is one of `file` (make or open the state file), `hash`, `commit`,
   * `shares`, `ready`, `groups`, `open`, `wait` and `over`; `mine` says which
   * of their steps the chain holds; `why` explains a `wait` or an `over`.
   */
  async next() {
    let state = new ProvedState(this.client, this.minHeight);
    const get = (name) => state.get(this.#key(name));
    const own = pad(this.index, 2);
    const meta = await get('meta');
    if (meta === null) throw new FlowError('The node does not know this election.');
    const n = this.config.trustees.length;
    const [hash, commit, shares, ready, seed] = await Promise.all(['dkg/hash', 'dkg/commit', 'dkg/shares', 'dkg/ready', 'seed/share'].map((name) => get(`${name}/${own}`)));
    const mine = { hash: hash !== null, commit: commit !== null, shares: shares !== null, ready: ready !== null, groups: seed !== null, open: false };
    const answer = (step, more = {}) => ({ step, mine, meta, ...more });

    if (meta.status === 'failed') return answer('over', { why: 'This election was called off. There is nothing left for you to do.' });
    if (meta.status === 'tallied') return answer('over', { why: 'This election is counted. Your work is done.' });
    if (this.#session !== null && hash !== null && hash !== toHex(this.#session.commitHash)) {
      throw new FlowError('Your first message on the chain does not come from this election file. Open the file you saved when you took your first step.');
    }
    if (meta.status === 'closed') {
      state = new ProvedState(this.client, Math.max(this.minHeight, meta.closed_height));
      const covers = await this.#covers(state, meta);
      const pieces = owedPieces(covers, batchSize(this.config, this.workLimit));
      mine.open = pieces.length === 0;
      if (mine.open) return answer('wait', { why: 'Your part is on the chain. The count appears once enough trustees have done theirs.' });
      if (meta.combined >= meta.positions) return answer('wait', { why: 'Enough trustees have opened the ballots. The result is in the next block.' });
      return answer(this.hasSession ? 'open' : 'file', { made: true, pieces, owed: pieces.reduce((sum, [, count]) => sum + count, 0) });
    }
    if (!this.hasSession) {
      const owes = !ready || (meta.roll_sealed && meta.ring_seed === null && seed === null);
      if (owes) return answer('file', { made: hash !== null });
    }
    if (!meta.dkg_complete) {
      if (hash === null) return answer('hash');
      if (meta.dkg_hashes < n) return answer('wait', { why: `The other trustees still have to take their first step. ${meta.dkg_hashes} of ${n} are done.` });
      if (commit === null) return answer('commit');
      if (shares === null) return answer('shares');
      if (meta.dkg_commits < n || meta.dkg_shares < n) return answer('wait', { why: `The other trustees still have to send their pieces. ${Math.min(meta.dkg_commits, meta.dkg_shares)} of ${n} are done.` });
      if (ready === null) return answer('ready');
      return answer('wait', { why: `The other trustees still have to check their pieces. ${meta.dkg_ready} of ${n} are done.` });
    }
    if (!meta.roll_sealed) return answer('wait', { why: 'The election key is made. The registrar still has to close the voter list.' });
    if (meta.ring_seed === null) return seed === null ? answer('groups') : answer('wait', { why: 'Your part is on the chain. The groups are made once enough trustees have done theirs.' });
    return answer('wait', { why: 'Everything is ready for voting. You are needed again when voting is over, with the same three files.' });
  }

  async #covers(state, meta) {
    const covers = [];
    for (let first = 0; first < meta.positions; first += MAX_BATCH) {
      const length = Math.min(MAX_BATCH, meta.positions - first);
      const cover = (await state.get(this.#key(`cover/${pad(this.index, 2)}/${pad(first / MAX_BATCH, 6)}`))) ?? '0'.repeat(length);
      if (typeof cover !== 'string' || cover.length !== length || !/^[01]+$/.test(cover)) throw new FlowError('The record of your parts on the chain is malformed.');
      covers.push(cover);
    }
    return covers;
  }

  // -- doing it ----------------------------------------------------------------------------------------

  async #signed(type, payload) {
    const tx = await this.#signKey.signTx(this.chainId, type, { ...payload, election_id: this.idHex });
    this.minHeight = Math.max(this.minHeight, await this.send(tx));
  }

  /** Do the step `next()` named, if it is still the next one, and say what comes after it. */
  async act(step, progress = async () => {}) {
    const now = await this.next();
    if (now.step !== step) return now; // it was done meanwhile, by the command or in another window
    const session = this.#session;
    if (step === 'hash') await this.#signed('dkg_precommit', { commitment_hash: toHex(session.commitHash) });
    else if (step === 'commit') await this.#signed('dkg_commit', { commitment: session.commitment.toObj(), salt: toHex(session.commitSalt) });
    else if (step === 'shares') {
      const stored = await new ProvedState(this.client, this.minHeight).get(this.#key(`dkg/commit/${pad(this.index, 2)}`));
      if (JSON.stringify(stored) !== JSON.stringify(session.commitment.toObj())) throw new FlowError('Your commitment on the chain does not come from this election file. Nothing was sent.');
      const shares = await session.shares();
      if (!verifyShares(this.electionId, this.#transportKeys, decodeShares(shares))) throw new FlowError('The sealed pieces did not come out right. Nothing was sent.');
      await this.#signed('dkg_shares', { shares });
    } else if (step === 'ready') {
      const complaints = await this.#receive();
      if (complaints.length > 0) {
        // One accepted report ends the election; more would be refused.
        await this.#signed('dkg_complaint', { complaint: complaints[0] });
        return { ...(await this.next()), reported: complaints[0].dealer };
      }
      await this.#signed('dkg_ready', { proof: session.readyProof() });
    } else if (step === 'groups') {
      await this.#checkedShare();
      await this.#signed('ring_seed_share', { partial: session.ringSeedShare(fromHex(now.meta.roll_digest, 32)) });
    } else if (step === 'open') {
      await this.#checkedShare();
      const state = new ProvedState(this.client, Math.max(this.minHeight, now.meta.closed_height));
      let done = 0;
      for (const [first, count] of now.pieces) {
        const bases = await this.#bases(state, first, count);
        await this.#signed('decrypt_share', { batch: session.decryptionBatch(first, bases) });
        done += count;
        await progress(done, now.owed);
      }
    } else throw new FlowError('There is nothing to do now.');
    const after = await this.next();
    if (after.step === step) throw new FlowError('The chain does not show this step as done. Look at the election again before you go on.');
    return after;
  }

  /** The points to open at these positions, from one proved list of the closed election. */
  async #bases(state, first, count) {
    const chunk = Math.floor(first / MAX_BATCH);
    const list = await state.get(this.#key(`bases/${pad(chunk, 6)}`));
    const wanted = Array.isArray(list) ? list.slice(first - chunk * MAX_BATCH, first - chunk * MAX_BATCH + count) : [];
    if (wanted.length !== count) throw new FlowError('The list of what to open is incomplete on this node. Nothing was sent.');
    return wanted.map((hex) => Point.fromHex(hex));
  }

  /** Open and check the pieces the other trustees sealed for this one. */
  async #receive() {
    const state = new ProvedState(this.client, this.minHeight);
    const numbers = this.config.trustees.map((_, i) => pad(i + 1, 2));
    const commitments = await Promise.all(numbers.map((number) => state.get(this.#key(`dkg/commit/${number}`))));
    const messages = await Promise.all(numbers.map((number) => state.get(this.#key(`dkg/shares/${number}`))));
    if ([...commitments, ...messages].includes(null)) throw new FlowError('The node does not show every trustee’s message yet. Try again in a moment.');
    return this.#session.receive(commitments.map((obj) => DkgCommitment.fromObj(obj)), messages.map((obj) => decodeShares(obj)));
  }

  /** Have the share of the election key ready, and hold it against the key the chain has for this trustee. */
  async #checkedShare() {
    if (!this.#session.hasShare && (await this.#receive()).length > 0) throw new FlowError('The pieces sealed for you do not hold. Nothing was sent.');
    const keys = await new ProvedState(this.client, this.minHeight).get(this.#key('key'));
    if (keys?.verification_keys?.[this.index - 1] !== this.#session.verificationKey.toHex()) throw new FlowError('Your share does not belong to the election key on the chain. Nothing was sent.');
  }
}

