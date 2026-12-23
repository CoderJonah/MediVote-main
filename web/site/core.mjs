// The site around the voting session: which chain it talks to, which screen
// is showing, and the few pieces every screen is built from.
//
// The voting itself (keys, ballots, proofs, checks) is ui/session.mjs, the
// same code the plain page uses.  This file decides nothing about it.
//
// Nothing is kept between visits: no cookies, no local storage.  What the
// address bar holds after the `#` is the name of a screen and, on some, the
// public id of an election.

import { renderChecks } from '../ui/dom.mjs';
import { FlowError, VotingSession, explain, platformProblem } from '../ui/session.mjs';
import { fill, maker } from './dom.mjs';
import { PracticeNode } from './practice.mjs';
import { plural, shortHex } from './words.mjs';

const HEX64 = /^[0-9a-f]{64}$/;
const POLL_MS = 10000;

/** `#vote-<id>` as `{name: 'vote', id}`; anything without an id as `{name, id: null}`. */
export function parseRoute(hash) {
  const text = String(hash ?? '').replace(/^#/, '');
  if (text === '') return { name: 'home', id: null };
  const cut = text.lastIndexOf('-');
  const tail = text.slice(cut + 1);
  if (cut > 0 && HEX64.test(tail)) return { name: text.slice(0, cut), id: tail };
  return { name: text.slice(0, 40), id: null };
}
export const routeTo = (name, id = null) => (id === null ? `#${name}` : `#${name}-${id}`);

/** Check the shape of site.json.  Anything unexpected becomes the safe default: no network, no operator. */
export function readConfig(value) {
  const text = (item, most) => (typeof item === 'string' && item.length > 0 && item.length <= most ? item : null);
  const operator = text(value?.operator?.name, 80);
  const net = value?.network;
  const network =
    net && text(net.genesis, 200) && /^[\w./-]+\.json$/.test(net.genesis) && !net.genesis.includes('..') && HEX64.test(String(net.genesis_hash))
      ? { name: text(net.name, 80) ?? 'Election network', genesis: net.genesis, genesisHash: net.genesis_hash, node: text(net.node, 200) ?? '' }
      : null;
  return {
    operator: operator === null ? null : { name: operator, describesItself: text(value.operator.describes_itself, 200) },
    source: /^https:\/\//.test(text(value?.source, 200) ?? '') ? value.source : null,
    network,
  };
}

/** What organizers need from a genesis file that `Genesis.decode` has already accepted. */
function genesisDetails(bytes) {
  const { admins, params } = JSON.parse(new TextDecoder().decode(bytes));
  return { admins, workLimit: params.max_block_cost ?? params.max_txs_per_block };
}

export class Site {
  constructor(doc, environment) {
    this.doc = doc;
    this.env = environment;
    this.platform = environment.platform ?? globalThis;
    Object.assign(this, maker(doc));
    this.config = readConfig(null);
    this.session = null;
    this.practice = null;
    this.network = null; // {kind: 'practice' | 'live', name, chainId, fingerprint, genesis, origin}
    this.networkProblem = '';
    this.listeners = new Set();
    this.spare = null; // the practice voter's key in use: {id, secret}
    this.receipts = []; // receipts of ballots cast since the page was opened
    this.kept = new Map(); // forms that keep what was typed while other screens are looked at
    this.cleanups = [];
    this.visit = 0;
    this.silent = false; // the node has not answered the last few looks
  }

  get isPractice() {
    return this.network?.kind === 'practice';
  }

  get client() {
    return this.session?.client ?? null;
  }

  changed() {
    for (const listener of this.listeners) listener();
  }

  // -- networks ---------------------------------------------------------------------------------

  async loadConfig() {
    try {
      const response = await this.env.fetch('site.json', { cache: 'no-store', credentials: 'omit' });
      if (response.ok) this.config = readConfig(JSON.parse(await response.text()));
    } catch (error) {
      // No configuration: the site still works for practice and with a genesis file loaded by hand.
    }
  }

  /** Connect to the network of site.json, if it names one.  Problems are kept as a sentence, not thrown. */
  async connectConfigured() {
    const { network } = this.config;
    if (network === null) return;
    try {
      const response = await this.env.fetch(network.genesis, { cache: 'no-store', credentials: 'omit' });
      if (!response.ok) throw new FlowError('The genesis file of this site could not be loaded.');
      await this.connectLive(new TextEncoder().encode(await response.text()), network.node || this.env.origin, { name: network.name, expected: network.genesisHash });
    } catch (error) {
      this.networkProblem = explain(error);
      this.changed();
    }
  }

  /** Trust this genesis file and use this node.  `expected`: the fingerprint the file must have. */
  async connectLive(genesisBytes, address, { name = null, expected = null } = {}) {
    const session = new VotingSession({ fetch: this.env.fetch, platform: this.platform });
    const genesis = session.loadGenesis(genesisBytes);
    if (expected !== null && genesis.hashHex !== expected) {
      throw new FlowError('The genesis file does not have the fingerprint this site was set up with. Do not vote here until its operator has explained why.');
    }
    const node = await session.connect(address);
    this.#adopt(session, null, { kind: 'live', name: name ?? genesis.chainId, chainId: genesis.chainId, fingerprint: genesis.hashHex, origin: node.origin, ...genesisDetails(genesisBytes) });
  }

  async startPractice() {
    if (this.practice !== null) return;
    const response = await this.env.fetch('practice/chain.json', { credentials: 'omit' });
    if (!response.ok) throw new FlowError('The practice elections could not be loaded.');
    const node = await PracticeNode.create(JSON.parse(await response.text()));
    const session = new VotingSession({ fetch: node.fetch, platform: this.platform });
    const genesis = session.loadGenesis(node.genesisBytes);
    await session.connect(node.origin);
    this.#adopt(session, node, { kind: 'practice', name: 'Practice', chainId: genesis.chainId, fingerprint: genesis.hashHex, origin: node.origin, ...genesisDetails(node.genesisBytes) });
  }

  /** Forget the practice chain and everything done on it, and go back to the site's own network, if any. */
  async leavePractice() {
    this.#adopt(null, null, null);
    await this.connectConfigured();
  }

  #adopt(session, practice, network) {
    this.session?.forgetKey();
    this.session = session;
    this.practice = practice;
    this.network = network;
    this.networkProblem = '';
    this.spare = null;
    this.receipts.length = 0;
    this.kept.clear();
    if (network !== null) network.genesis = session.genesis;
    this.changed();
  }

  requireClient() {
    if (this.client === null) throw new FlowError('Connect to an election network first, or start practice.');
    return this.client;
  }

  /** Milliseconds since 1970: the practice chain keeps its own time, which jumps ahead. */
  now() {
    return this.isPractice ? Math.max(Date.now(), this.practice.timeMs) : Date.now();
  }

  /**
   * Send a transaction and wait until it is in a block.  Being in a block is
   * not yet having worked: the caller looks at the election afterwards.
   */
  async sendAndWait(tx) {
    const client = this.requireClient();
    const { txId } = await client.submitTx(tx);
    for (let i = 0; i < 40; i++) {
      const located = await client.tx(txId);
      if (located.found) return located.height;
      await new Promise((resolve) => this.env.setTimeout(resolve, 1500));
    }
    throw new FlowError('The node took this, but it is not in a block after a minute. Look at the election again before you send anything twice.');
  }

  /** Why this browser cannot vote, or ''. */
  platformProblem() {
    return platformProblem(this.platform);
  }

  // -- the life of a screen --------------------------------------------------------------------------

  /** Called by the router before another screen is shown. */
  endVisit() {
    this.visit += 1;
    for (const cleanup of this.cleanups.splice(0)) cleanup();
  }

  onLeave(cleanup) {
    this.cleanups.push(cleanup);
  }

  /** A function that says whether the screen it was made on is still showing. */
  stillHere() {
    const visit = this.visit;
    return () => visit === this.visit;
  }

  /** Run `task` every few seconds while this screen is showing and the page can be seen. */
  poll(task, everyMs = POLL_MS) {
    const here = this.stillHere();
    let timer = null;
    let missed = 0;
    const heard = (silent) => {
      if (silent === this.silent) return;
      this.silent = silent;
      this.drawFrame?.();
      this.announce(silent ? 'The node is not answering. What you see may be old.' : 'The node is answering again.');
    };
    const next = () => {
      timer = this.env.setTimeout(async () => {
        if (!here()) return;
        if (!this.doc.hidden) {
          try {
            await task();
            missed = 0;
          } catch (error) {
            missed += 1; // one missed look is not worth a message
          }
          if (here()) heard(missed >= 3);
        }
        if (here()) next();
      }, everyMs);
    };
    next();
    this.onLeave(() => {
      this.env.clearTimeout(timer);
      this.silent = false;
    });
  }

  go(name, id = null) {
    this.env.go(routeTo(name, id));
  }

  /** Read out by a screen reader without moving anything on the screen. */
  announce(text) {
    const box = this.doc.getElementById('announcer');
    if (box) box.textContent = text;
  }

  // -- pieces of a screen -------------------------------------------------------------------------------

  fill(node, ...children) {
    fill(this.doc, node, ...children);
  }

  link(text, name, id = null, attributes = {}) {
    return this.h('a', { href: routeTo(name, id), ...attributes }, text);
  }

  heading(title, lead = null) {
    return this.h('header', { class: 'page-head' }, this.h('h1', { tabindex: '-1' }, title), lead === null ? null : this.h('p', { class: 'lead' }, lead));
  }

  /** A box that says something: `kind` is 'note', 'warn', 'bad' or 'good'; the title says the kind in words. */
  box(kind, title, ...children) {
    return this.h('div', { class: `box box-${kind}`, role: kind === 'bad' ? 'alert' : null }, this.h('p', { class: 'box-title' }, title), children);
  }

  problem(error, title = 'That did not work') {
    return this.box('bad', title, this.h('p', {}, typeof error === 'string' ? error : explain(error)));
  }

  /**
   * A button that runs `action`.  While it runs, the button cannot be pressed
   * again and shows `working`; an error is shown in `problems`, or below the button.
   */
  button(label, action, { primary = false, working = null, problems = null, id = null, small = false, describedby = null } = {}) {
    const own = problems === null;
    const place = problems ?? this.h('div', { class: 'button-problem' });
    const button = this.h('button', { type: 'button', id, class: `button${primary ? ' primary' : ''}${small ? ' small' : ''}`, 'aria-describedby': describedby }, label);
    let running = false;
    const press = async () => {
      if (running) return;
      running = true;
      this.fill(place);
      const wasDisabled = button.disabled;
      button.disabled = true;
      if (working !== null) this.fill(button, working);
      try {
        await action(button);
      } catch (error) {
        this.fill(place, this.problem(error));
      } finally {
        running = false;
        button.disabled = wasDisabled;
        if (working !== null) this.fill(button, label);
        // A browser takes the focus away from a button that is disabled or gone; nobody should have to start at the top again.
        if (this.doc.activeElement === null || this.doc.activeElement === this.doc.body) {
          (button.isConnected ? button : this.doc.querySelector('#main h1'))?.focus({ preventScroll: true });
        }
      }
    };
    button.addEventListener('click', press);
    return own ? this.h('div', { class: 'button-line' }, button, place) : button;
  }

  /** A labelled control.  `control` must have an id. */
  field(label, control, hint = null) {
    const id = control.getAttribute('id');
    if (hint !== null) control.setAttribute('aria-describedby', `${id}-hint`);
    return this.h('div', { class: 'field' }, this.h('label', { for: id }, label), hint === null ? null : this.h('p', { class: 'hint', id: `${id}-hint` }, hint), control);
  }

  input(id, type = 'text', attributes = {}) {
    return this.h('input', { id, type, autocomplete: 'off', spellcheck: 'false', autocapitalize: 'none', ...attributes });
  }

  /** `[term, value]` pairs; a value may be text or an element. */
  facts(pairs) {
    return this.h('dl', { class: 'facts' }, pairs.filter(Boolean).map(([term, value]) => this.h('div', {}, this.h('dt', {}, term), this.h('dd', {}, value))));
  }

  /** A long id: its two ends, and the whole of it on request, with a button that copies it. */
  code(hex) {
    if (typeof hex !== 'string' || hex.length < 20) return this.h('code', {}, String(hex));
    return this.h('details', { class: 'long' }, this.h('summary', {}, this.h('code', {}, shortHex(hex))), this.h('code', { class: 'whole' }, hex), this.copy(hex, 'Copy'));
  }

  /** A button that copies public text (an id, a command, a registration line).  Never used for a secret. */
  copy(text, label = 'Copy') {
    const button = this.h('button', { type: 'button', class: 'button small' }, label);
    button.addEventListener('click', async () => {
      let done = false;
      try {
        done = await this.env.copy(typeof text === 'function' ? text() : text);
      } catch (error) {
        done = false;
      }
      this.fill(button, done ? 'Copied' : 'Select the text to copy it');
      this.announce(done ? 'Copied.' : 'This browser did not allow copying. Select the text instead.');
      this.env.setTimeout(() => this.fill(button, label), 2500);
    });
    return button;
  }

  /** Text to copy whole: a command or a line to send. */
  copyBlock(text, label, { multiline = false } = {}) {
    return this.h('div', { class: 'copy-block' }, this.h('p', { class: 'copy-label' }, label), this.h('pre', { class: multiline ? 'lines' : 'wrap', tabindex: '0' }, this.h('code', {}, text)), this.copy(text));
  }

  /** What was checked, folded: how many held, and every one of them in words. */
  checks(checks, { open = false } = {}) {
    const count = (ok) => checks.filter((item) => item.ok === ok).length;
    const failed = count(false);
    const parts = [plural(count(true), 'thing') + ' verified'];
    if (count(null) > 0) parts.push(`${count(null)} taken on the node's word`);
    if (failed > 0) parts.unshift(`${failed} FAILED`);
    const list = this.h('ul', { class: 'checks' });
    renderChecks(this.doc, list, checks);
    return this.h('details', { class: `checked${failed > 0 ? ' checked-failed' : ''}`, open: open || failed > 0 }, this.h('summary', {}, parts.join(', ')), list);
  }

  /** Fill `place` with what `load` returns, with a waiting line before and an error with a retry after. */
  async show(place, load, waiting = 'Loading…') {
    const here = this.stillHere();
    this.fill(place, this.h('p', { class: 'waiting', role: 'status' }, waiting));
    try {
      const content = await load();
      if (here()) {
        this.fill(place, content);
        // The router left the focus on `main` when the screen had no heading yet.
        if (this.doc.activeElement === this.doc.getElementById('main')) place.querySelector('h1')?.focus({ preventScroll: true });
      }
      return true;
    } catch (error) {
      if (here()) {
        // A screen always has its heading, also when it has nothing else to show.
        const heading = this.doc.querySelector('#main h1') ? null : this.heading('Something is missing here');
        this.fill(place, heading, this.problem(error, 'This could not be loaded'), this.button('Try again', () => this.show(place, load, waiting)));
        if (heading !== null && this.doc.activeElement === this.doc.getElementById('main')) heading.querySelector('h1').focus({ preventScroll: true });
      }
      return false;
    }
  }

  /** Give the reader a file.  Where the browser refuses, the text itself is shown to copy by hand. */
  async save(name, bytes, place = null) {
    const result = await this.env.download(name, bytes);
    if (place === null) return;
    const text = new TextDecoder().decode(bytes);
    const area = this.h('textarea', { id: `text-of-${name.replace(/\W/g, '-')}`, rows: '4', readonly: true, value: text, spellcheck: 'false' });
    this.fill(
      place,
      this.h('p', {}, result === false ? `This browser did not save ${name}. Copy the text below into a file of that name.` : `Saved as ${name}. Check that the file is there.`),
      this.h('details', { open: result === false }, this.h('summary', {}, 'Show the file as text'), this.field(`Contents of ${name}`, area)),
    );
  }

  /** The bytes of the file chosen in an `<input type=file>`, or a FlowError. */
  async chosen(input, what) {
    const file = input.files?.[0];
    if (!file) throw new FlowError(`Choose ${what} first.`);
    return this.env.readFile(file);
  }

  /** Shown on every screen that needs a chain when there is none. */
  needNetwork() {
    const live = this.config.network !== null;
    return this.box(
      'note',
      live ? 'This site could not connect to its election network' : 'No election network is connected yet',
      this.h('p', {}, live ? `${this.networkProblem} You can try again, or look around with practice elections.` : 'Try the practice elections: they run inside this page, with made-up voters, and nothing is sent anywhere.'),
      this.h('div', { class: 'row' }, this.practiceButton(), live ? this.button('Try again', () => this.connectConfigured()) : this.link('Connect to a node', 'network', null, { class: 'button' })),
    );
  }

  practiceButton(label = 'Start practice', then = null) {
    return this.button(label, async () => {
      await this.startPractice();
      if (then !== null) then();
    }, { primary: true, working: 'Loading practice…' });
  }
}
