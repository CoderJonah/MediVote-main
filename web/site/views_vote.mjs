// The voter's screens: vote, register, and check a receipt.  Everything that
// matters (the key, the ballot, the proofs, the checks) is done by
// ui/session.mjs; this file shows it and asks for it in the right order.

import { fromHex } from '../js/medivote/codec.mjs';
import { randomBytes } from '../js/medivote/group.mjs';
import { RollEntry } from '../js/medivote/roll.mjs';
import * as rank from '../ui/ranking.mjs';
import { FlowError, MIN_PASSWORD_CHARS, decodeReceipt, encodeReceipt, explain, refusedByNode } from '../ui/session.mjs';
import { rollAddTx } from './roles.mjs';
import { modeOf, plural, statusOf, when } from './words.mjs';

const KEY_FILE = 'medivote-key.json';
const RECEIPT_FILE = 'medivote-receipt.json';
const LOOK_EVERY_MS = 1500;
const LOOK_TIMES = 40;

const pause = (site, ms) => new Promise((resolve) => site.env.setTimeout(resolve, ms));

// -- vote ----------------------------------------------------------------------------------------

const STEPS = ['Your key', 'Your ranking', 'Read it back', 'Receipt'];

export function vote(site, id) {
  const { h } = site;
  const place = h('div', {});
  const node = h('div', { class: 'wrap page narrow' }, h('p', { class: 'back' }, site.link('About this election', 'election', id)), place);
  const done = { title: 'Vote', node };
  if (site.client === null) {
    site.fill(place, site.heading('Vote'), site.needNetwork());
    return done;
  }
  const unable = site.platformProblem();
  if (unable !== '') {
    site.fill(place, site.heading('Vote'), site.box('bad', 'This browser cannot vote', h('p', {}, unable)));
    return done;
  }
  const { session } = site;
  site.onLeave(() => leave(site));
  site.show(
    place,
    async () => {
      const summary = await session.loadElection(id);
      const phase = session.votingPhase();
      if (!phase.open) return notOpen(site, id, summary);
      if (!summary.canVote) throw new FlowError('The node says voting is open, but it did not give the election key and the voter groups. Ask another node.');
      return booth(site, id, summary);
    },
    'Loading the election and checking it…',
  );
  return done;
}

/** Whatever happens to the screen, the key does not stay, and an unused practice key goes back in the box. */
function leave(site) {
  site.session?.forgetKey();
  if (site.spare !== null && site.practice !== null) site.practice.returnVoter(site.spare.id, site.spare.secret);
  site.spare = null;
}

function notOpen(site, id, summary) {
  const { h } = site;
  const { config } = site.session.election;
  const lines = {
    setup: [`Voting opens ${when(config.opensAtMs)}. Until the voter list is closed you can still ask to be added to it.`, site.link('Register to vote', 'register', id, { class: 'button primary' })],
    ready: [`Voting opens ${when(config.opensAtMs)}. Come back then, with your key file and its password.`, site.link('Check that my key is on the list', 'register', id, { class: 'button' })],
    closed: ['Voting is over. The trustees are opening the ballots.', site.link('Follow the count', 'election', id, { class: 'button' })],
    tallied: ['Voting is over and the ballots are counted.', site.link('See the result', 'result', id, { class: 'button primary' })],
    failed: ['This election was called off. No ballot can be cast in it.', site.link('See what happened', 'election', id, { class: 'button' })],
  };
  const [line, action] = lines[summary.status] ?? [site.session.votingPhase().reason, null];
  return h('div', {}, site.heading(summary.title, line), h('div', { class: 'row' }, action, summary.status === 'closed' || summary.status === 'tallied' ? site.link('Check my ballot', 'check', null, { class: 'button' }) : null));
}

/** The four steps, one at a time, in one place. */
function booth(site, id, summary) {
  const { h, session } = site;
  const names = summary.candidates;
  const steps = h('ol', { class: 'steps', 'aria-label': 'Steps' });
  const stage = h('div', { class: 'stage' });
  let order = names.map((_, i) => i); // the order the choices are listed in, before they are ranked
  let ranking = rank.emptyRanking(names.length);

  function step(at, ...content) {
    site.fill(steps, STEPS.map((name, i) => h('li', { class: i < at ? 'step-done' : i === at ? 'step-now' : null, 'aria-current': i === at ? 'step' : null }, h('span', { class: `oval${i < at ? ' oval-filled' : ''}`, 'aria-hidden': 'true' }, String(i + 1)), h('span', {}, name, i < at ? h('span', { class: 'said' }, ' (done)') : null))));
    const title = h('h2', { tabindex: '-1' }, STEPS[at]);
    site.fill(stage, title, content);
    return title;
  }

  // 1. the key
  function askForKey(problem = null) {
    const file = h('input', { id: 'vote-key-file', type: 'file', accept: '.json,application/json' });
    const password = site.input('vote-key-password', 'password', { autocomplete: 'current-password' });
    const problems = h('div', { class: 'button-problem' }, problem);
    const accept = () => {
      const eligible = session.eligibility();
      if (!eligible.onRoll) {
        session.forgetKey();
        throw new FlowError(`${eligible.reason} The list is closed, so no key can be added to it any more. Check that you chose the key file you registered with.`);
      }
      askForRanking().focus();
    };
    const open = site.button(
      'Open my key',
      async () => {
        const bytes = await site.chosen(file, 'your key file');
        const secret = password.value;
        password.value = '';
        await session.loadKey(bytes, secret);
        accept();
      },
      { primary: !site.isPractice, working: 'Opening your key…', problems },
    );
    const own = h('div', {}, site.field('Your key file', file, 'The file you saved when you registered.'), site.field('Password of the key file', password), open, h('p', { class: 'hint' }, 'The key is opened on this device and is never sent. It is forgotten when you leave this screen. ', site.link('What this page cannot protect', 'safety')));
    const spare = site.isPractice ? site.practice.sparesFor(id) : 0;
    const practice = site.isPractice
      ? h(
          'div',
          { class: 'practice-panel' },
          spare > 0
            ? [
                h('p', {}, 'In practice you can borrow a made-up voter. ', h('b', {}, 'In a real election you open your own key file here.')),
                site.button(
                  "Use a practice voter's key",
                  async () => {
                    const voter = site.practice.takeVoter(id);
                    site.spare = { id, secret: voter.secret };
                    // Through a key file, as a voter's own key goes, but one that is quick to open.
                    const secret = 'only for practice';
                    await session.loadKey(await voter.key.encrypt(secret, { scryptN: 1024 }), secret);
                    accept();
                  },
                  { primary: true, working: 'Borrowing a key…', problems },
                ),
              ]
            : h('p', {}, 'Every practice voter in this election has voted.'),
        )
      : null;
    return step(0, practice, site.isPractice ? h('details', {}, h('summary', {}, 'Or open a key file, as in a real election'), own) : own, problems);
  }

  // 2. the ranking
  function askForRanking() {
    const list = h('ol', { class: 'ballot ballot-ranked', 'aria-label': 'Your ranking, best first' });
    const pool = h('ul', { class: 'ballot ballot-pool', 'aria-label': 'Not ranked' });
    const head = h('p', { class: 'ballot-hint' });
    const problems = h('div', { class: 'button-problem' });
    const controls = new Map();
    const focusOn = (choice, what) => {
      const row = controls.get(choice);
      const wanted = row?.[what];
      (wanted && !wanted.disabled ? wanted : (row?.up && !row.up.disabled ? row.up : row?.down && !row.down.disabled ? row.down : (row?.pick ?? row?.out)))?.focus();
    };
    const change = (next, focus) => {
      if (next === ranking) return;
      ranking = next;
      site.fill(problems);
      draw();
      focus();
      site.announce(sayRanking(ranking, names));
    };
    const small = (label, sign, disabled, press) => h('button', { type: 'button', class: 'move', 'aria-label': label, disabled, on: { click: press } }, h('span', { 'aria-hidden': 'true' }, sign));
    function draw() {
      controls.clear();
      const { ranked } = ranking;
      site.fill(
        list,
        ranked.map((choice, i) => {
          const up = small(`Move ${names[choice]} up`, '↑', i === 0, () => change(rank.moveUp(ranking, choice), () => focusOn(choice, 'up')));
          const down = small(`Move ${names[choice]} down`, '↓', i === ranked.length - 1, () => change(rank.moveDown(ranking, choice), () => focusOn(choice, 'down')));
          const out = small(`Take ${names[choice]} out of the ranking`, '×', false, () => change(rank.remove(ranking, choice), () => focusOn(choice, 'pick')));
          controls.set(choice, { up, down, out });
          return h('li', { class: 'choice choice-ranked' }, h('span', { class: 'oval oval-filled', 'aria-hidden': 'true' }, String(i + 1)), h('span', { class: 'choice-name' }, names[choice]), h('span', { class: 'moves' }, up, down, out));
        }),
      );
      const left = order.filter((choice) => !ranked.includes(choice));
      site.fill(
        pool,
        left.map((choice) => {
          const pick = h(
            'button',
            { type: 'button', class: 'choice choice-pick', 'aria-label': `Rank ${names[choice]} ${ordinal(ranked.length + 1)}`, on: { click: () => change(rank.add(ranking, choice), () => (order.filter((c) => !ranking.ranked.includes(c)).length > 0 ? focusOn(nextAfter(left, choice), 'pick') : review.focus())) } },
            h('span', { class: 'oval', 'aria-hidden': 'true' }),
            h('span', { class: 'choice-name' }, names[choice]),
          );
          controls.set(choice, { pick });
          return h('li', {}, pick);
        }),
      );
      list.hidden = ranked.length === 0;
      pool.hidden = left.length === 0;
      site.fill(head, left.length === 0 ? 'All ranked. Use the arrows to change the order.' : ranked.length === 0 ? 'Press your first choice, then your second, and so on.' : `Press your ${ordinal(ranked.length + 1)} choice.`);
    }
    const shuffle = () => {
      order = shuffled(order);
      draw();
      site.announce('The choices are listed in a random order.');
    };
    const review = h('button', { type: 'button', class: 'button primary', on: { click: () => press() } }, 'Read my ballot back');
    async function press() {
      site.fill(problems);
      const missing = names.length - ranking.ranked.length;
      if (missing > 0 && !summary.allowTruncation) {
        site.fill(problems, site.box('bad', 'Rank every choice first', h('p', {}, `This election needs all of them ranked. ${plural(missing, 'choice is', 'choices are')} left.`)));
        return;
      }
      await askForReview();
    }
    draw();
    return step(
      1,
      h('p', { class: 'booth-title' }, summary.title),
      h('p', { class: 'hint' }, summary.allowTruncation ? 'Rank as many as you like. A choice you leave out counts below the ones you ranked.' : 'You must rank all of them.'),
      head,
      h('div', { class: 'paper' }, list, pool),
      h('div', { class: 'row' }, review, h('button', { type: 'button', class: 'button', on: { click: shuffle } }, 'List in random order'), h('button', { type: 'button', class: 'button', on: { click: () => change(rank.emptyRanking(names.length), () => focusOn(order[0], 'pick')) } }, 'Start over')),
      problems,
    );
  }

  // 3. read it back
  async function askForReview() {
    const waiting = step(2, h('p', { class: 'waiting', role: 'status' }, 'Sealing your ballot on this device. This can take a moment…'));
    waiting.focus();
    const here = site.stillHere();
    await pause(site, 20); // let the browser draw the line above before the work starts
    let preview;
    try {
      preview = await session.prepare(Array.from(ranking.ranked));
    } catch (error) {
      if (!here()) return;
      step(2, site.problem(error, 'Your ballot was not made'), h('div', { class: 'row' }, back())).focus();
      return;
    }
    if (!here()) return;
    const problems = h('div', { class: 'button-problem' });
    const cast = site.button('Cast my ballot', () => send(preview, problems), { primary: true, working: 'Sending…', problems });
    step(
      2,
      h('p', { class: 'booth-title' }, summary.title),
      h(
        'div',
        { class: 'paper' },
        preview.blank
          ? h('p', { class: 'blank' }, 'Your ballot is blank. It counts as a ballot, and it prefers nothing over anything else.')
          : h('ol', { class: 'ballot', 'aria-label': 'Your ballot, best first' }, preview.rankingNames.map((name, i) => h('li', { class: 'choice choice-ranked' }, h('span', { class: 'oval oval-filled', 'aria-hidden': 'true' }, String(i + 1)), h('span', { class: 'choice-name' }, name)))),
        preview.unrankedNames.length > 0 && !preview.blank ? h('p', { class: 'left-out' }, `Not ranked: ${preview.unrankedNames.join(', ')}`) : null,
      ),
      h('p', {}, h('b', {}, 'A ballot cannot be changed or taken back after it is cast.')),
      h('div', { class: 'row' }, cast, back()),
      problems,
      h(
        'details',
        {},
        h('summary', {}, 'What will be sent'),
        h('p', {}, 'Your ranking is inside, encrypted. Your name and your key are not.'),
        site.facts([
          ['Hidden among', `${plural(preview.ringSize, 'voter')} in your group`],
          ['After the count', modeOf(preview.mode).line],
          ['Sent to', site.isPractice ? 'The practice chain inside this page' : preview.node],
          ['Size', `${preview.txBytes.toLocaleString('en-US')} bytes`],
          ['Ballot number', site.code(preview.txId)],
          ['Mark of your key', site.code(preview.keyImage)],
        ]),
      ),
    ).focus();
  }

  const back = () =>
    h('button', { type: 'button', class: 'button', on: { click: () => { session.discardBallot(); askForRanking().focus(); } } }, 'Change my ranking');

  // 4. send it, and find it
  async function send(preview, problems) {
    // The receipt is known before anything is sent.  If the node's answer is
    // lost on the way, it is what tells the voter where the ballot is.
    const pending = session.pendingReceipt();
    const here = site.stillHere();
    const entry = { receipt: pending, title: summary.title, sure: false };
    let receipt;
    try {
      receipt = await session.cast();
    } catch (error) {
      if (pending === null) throw error;
      if (refusedByNode(error)) {
        // The node answered and did not take it.  Its own words, and what they mean most often.
        if (here()) {
          site.fill(
            problems,
            site.box('bad', 'The node did not take your ballot', h('p', {}, `It says: “${error.message}”`), /already/i.test(error.message) ? h('p', {}, 'A key can vote once. If you voted before, that ballot stands. ', site.link('Check it with your receipt', 'check')) : null),
          );
        }
        return;
      }
      keepReceipt(site, entry);
      if (here()) unsure(error, entry, problems);
      return;
    }
    entry.receipt = receipt;
    entry.sure = true;
    keepReceipt(site, entry);
    site.spare = null; // used: it does not go back to the box
    session.forgetKey(); // the key has done its work
    if (here()) await finished(entry);
  }

  function unsure(error, entry, problems) {
    const found = h('div', { role: 'status' });
    site.fill(
      problems,
      site.box(
        'warn',
        'It is not clear whether your ballot arrived',
        h('p', {}, explain(error)),
        h('p', {}, 'Look for it on the chain first. If it is there, you have voted. If it is still missing after a minute, send it again: it is the same ballot, and a key can never vote twice.'),
        h(
          'div',
          { class: 'row' },
          site.button('Look for my ballot', async () => {
            const report = await session.checkReceipt(entry.receipt);
            if (report.found) {
              entry.sure = true;
              site.spare = null;
              session.forgetKey();
              await finished(entry);
            } else site.fill(found, h('p', {}, 'It is not on the chain so far.'));
          }, { primary: true, working: 'Looking…', problems: found }),
          h('span', {}, 'Then, if needed, press "Cast my ballot" again.'),
        ),
        found,
      ),
    );
  }

  async function finished(entry) {
    const status = h('div', { role: 'status' });
    const file = h('div', {});
    const heading = step(
      3,
      status,
      h('p', {}, 'Save your receipt. It finds your ballot again, on this page or any other copy of it.'),
      h('div', { class: 'row' }, site.button('Save my receipt', () => site.save(RECEIPT_FILE, new TextEncoder().encode(encodeReceipt(entry.receipt)), file), { primary: true })),
      file,
      site.box(
        'warn',
        'Keep the receipt to yourself',
        h('p', {}, summary.mode === 'encrypted_ranking' ? 'It shows no ranking now. After the count, anyone who has it can look up how this ballot was opened.' : 'It does not show how you voted. It does show that a ballot is yours.'),
      ),
      receiptFacts(site, entry.receipt),
      h('div', { class: 'row' }, site.link(site.isPractice ? 'Close voting and count it' : 'Follow the election', 'election', id, { class: 'button' })),
    );
    heading.focus();
    await lookFor(site, entry.receipt, status);
  }

  askForKey();
  const checks = [...session.election.checks, ...session.ringChecks];
  const unproven = checks.filter((item) => item.ok !== true);
  return h(
    'div',
    { class: 'booth' },
    h('h1', { tabindex: '-1' }, 'Vote'),
    unproven.length > 0
      ? site.box('bad', 'This node does not prove its answers', h('p', {}, 'This page will not build a ballot here, because a false key could reveal your ranking. Use another node.'), site.checks(checks))
      : null,
    steps,
    stage,
  );
}

function keepReceipt(site, entry) {
  if (!site.receipts.some((item) => item.receipt.txId === entry.receipt.txId)) site.receipts.push(entry);
}

function receiptFacts(site, receipt) {
  return site.h('details', {}, site.h('summary', {}, 'What is on the receipt'), site.facts([['Election', site.code(receipt.electionId)], ['Ballot number', site.code(receipt.txId)], ['Mark of your key', site.code(receipt.keyImage)]]));
}

/** Look every moment until the ballot is in a block, or for about a minute. */
async function lookFor(site, receipt, place) {
  const { h } = site;
  const here = site.stillHere();
  site.fill(place, site.box('note', 'Your ballot was sent', h('p', { class: 'waiting' }, 'Looking for it on the chain…')));
  for (let i = 0; i < LOOK_TIMES && here(); i++) {
    let report = null;
    try {
      report = await site.session.checkReceipt(receipt);
    } catch (error) {
      report = null; // no answer this time: look again
    }
    if (!here()) return;
    if (report?.found) {
      site.fill(place, reportBox(site, report));
      return;
    }
    await pause(site, LOOK_EVERY_MS);
  }
  if (here()) site.fill(place, site.box('warn', 'Your ballot is not in a block yet', h('p', {}, 'The node took it, and it is still not on the chain. Save your receipt and check it again later. If it stays missing, ask another node.')));
}

/** What a check of a receipt found, as a box with every single check under it. */
export function reportBox(site, report) {
  const { h } = site;
  if (!report.found) return site.box('warn', 'Not found', h('p', {}, 'This node does not know the ballot. A new ballot needs a few seconds to get into a block. If it stays missing, ask another node.'));
  const at = `block ${report.height}, ${report.time}`;
  if (report.summary === 'verified') return site.box('good', 'Your ballot is on the chain', h('p', {}, `It is in ${at}. That block is signed by the validators.`), site.checks(report.checks));
  if (report.summary === 'FAILED') return site.box('bad', 'Do not trust this answer', h('p', {}, `The node says the ballot is in ${at}, and that does not hold up. Ask another node.`), site.checks(report.checks, { open: true }));
  return site.box('warn', 'Found, but not proved', h('p', {}, `The node says the ballot is in ${at}. Some of it could not be verified.`), site.checks(report.checks, { open: true }));
}

const nextAfter = (left, choice) => left[left.indexOf(choice) + 1] ?? left[left.indexOf(choice) - 1];
const ORDINALS = ['', 'first', 'second', 'third', 'fourth', 'fifth', 'sixth', 'seventh', 'eighth', 'ninth', 'tenth'];
export function ordinal(n) {
  if (n < ORDINALS.length) return ORDINALS[n];
  const tail = n % 100 >= 11 && n % 100 <= 13 ? 'th' : ({ 1: 'st', 2: 'nd', 3: 'rd' }[n % 10] ?? 'th');
  return `${n}${tail}`;
}

/** One sentence that says the ranking, for someone who does not see it. */
export function sayRanking(state, names) {
  if (state.ranked.length === 0) return 'Nothing is ranked.';
  const left = state.n - state.ranked.length;
  return `Your ranking: ${state.ranked.map((choice, i) => `${i + 1}, ${names[choice]}`).join('; ')}.${left > 0 ? ` ${plural(left, 'choice')} not ranked.` : ''}`;
}

/** The same items in a random order (Fisher-Yates, from the browser's secure random numbers). */
export function shuffled(items) {
  const out = Array.from(items);
  for (let i = out.length - 1; i > 0; i--) {
    // Two bytes for at most 64 items; the numbers that would favour some places are thrown away.
    const limit = 65536 - (65536 % (i + 1));
    let draw;
    do {
      const [a, b] = randomBytes(2);
      draw = a * 256 + b;
    } while (draw >= limit);
    const j = draw % (i + 1);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

// -- a new key, wherever one is made ---------------------------------------------------------------------

/** Two password boxes and a button.  `make(password)` returns `{name, bytes, after}`; the passwords are cleared at once. */
export function newKeyForm(site, idPrefix, label, make) {
  const { h } = site;
  const password = site.input(`${idPrefix}-password`, 'password', { autocomplete: 'new-password' });
  const again = site.input(`${idPrefix}-again`, 'password', { autocomplete: 'new-password' });
  const place = h('div', { role: 'status' });
  const button = site.button(
    label,
    async () => {
      const unable = site.platformProblem();
      if (unable !== '') throw new FlowError(unable);
      const first = password.value;
      const second = again.value;
      if (Array.from(first).length < MIN_PASSWORD_CHARS) throw new FlowError(`Choose a password of at least ${MIN_PASSWORD_CHARS} characters. Whoever has the file and guesses the password has your key.`);
      if (first !== second) throw new FlowError('The two passwords are not the same.');
      const here = site.stillHere();
      const made = await make(first);
      password.value = '';
      again.value = '';
      if (!here()) return;
      site.fill(place);
      for (const { name, bytes } of made.files) {
        const spot = h('div', { class: 'saved' });
        place.append(spot);
        await site.save(name, bytes, spot);
      }
      if (made.after) place.append(made.after());
    },
    { primary: true, working: 'Making the key…' },
  );
  return h(
    'div',
    { class: 'new-key' },
    site.field('Choose a password', password, `At least ${MIN_PASSWORD_CHARS} characters. It encrypts the file. Nobody can reset it for you.`),
    site.field('The same password again', again),
    button,
    place,
  );
}

// -- register ------------------------------------------------------------------------------------------------

export function register(site, id) {
  const { h } = site;
  const place = h('div', {});
  const node = h('div', { class: 'wrap page narrow' }, h('p', { class: 'back' }, site.link('About this election', 'election', id)), place);
  const done = { title: 'Register to vote', node };
  if (site.client === null) {
    site.fill(place, site.heading('Register to vote'), site.needNetwork());
    return done;
  }
  const { session } = site;
  site.onLeave(() => session.forgetKey());
  site.show(
    place,
    async () => {
      const summary = await session.loadElection(id);
      const { election } = session;
      const listOpen = !election.rollSealed && summary.status === 'setup';
      const lead = listOpen
        ? 'You need a key, and the registrar needs one line from you. The key stays with you.'
        : summary.status === 'setup' || summary.status === 'ready' || summary.status === 'open'
          ? 'The voter list of this election is closed. You can still check that your key is on it.'
          : `This election is over (${statusOf(summary.status).label.toLowerCase()}). Registering is no longer possible.`;
      const answer = h('div', { role: 'status' });
      const file = h('input', { id: 'register-file', type: 'file', accept: '.json,application/json' });
      const password = site.input('register-password', 'password', { autocomplete: 'current-password' });
      const open = h(
        'div',
        {},
        site.field('Your key file', file),
        site.field('Password of the key file', password),
        site.button(
          'Open my key',
          async () => {
            const bytes = await site.chosen(file, 'your key file');
            const secret = password.value;
            password.value = '';
            await session.loadKey(bytes, secret);
            site.fill(answer, listOpen ? sendLine() : standing());
          },
          { working: 'Opening your key…', primary: !listOpen },
        ),
        answer,
      );
      const standing = () => {
        const eligible = session.eligibility();
        if (eligible.onRoll) return site.box('good', 'Your key is on the voter list', h('p', {}, `Your ballot will hide among ${plural(eligible.ringSize, 'voter')}.`), summary.status === 'open' ? site.link('Vote now', 'vote', id, { class: 'button primary' }) : null);
        if (session.rings === null) return site.box('note', 'This page cannot tell yet', h('p', {}, eligible.reason));
        return site.box('warn', 'Your key is not on the voter list', h('p', {}, 'The list is closed for good, so this key cannot vote in this election.'));
      };
      const sendLine = () => {
        const line = session.registrationLine();
        const handed = h('div', { role: 'status' });
        return h(
          'div',
          {},
          h('h3', {}, 'Send this line to the registrar'),
          h('p', {}, 'It holds your public key and a proof that you have the key that belongs to it. Nothing in it is secret. The registrar checks who you are, so send it the way they asked for.'),
          site.copyBlock(line, 'Your registration line', { multiline: true }),
          site.isPractice
            ? h(
                'div',
                { class: 'practice-panel' },
                h('p', {}, 'The registrar of the practice elections is made up too.'),
                site.button(
                  'Hand it to the practice registrar',
                  async () => {
                    const entry = RollEntry.fromObj(JSON.parse(line));
                    const tx = await rollAddTx(election.config.chainId, fromHex(id), [entry], site.practice.registrar);
                    await site.requireClient().submitTx(tx);
                    site.fill(handed, site.box('good', 'Your key is on the practice list', h('p', {}, 'Next, someone has to close the list. In practice that can be you.'), site.link('Open the organizer tools', 'manage', id, { class: 'button' })));
                  },
                  { working: 'Adding your key…' },
                ),
                handed,
              )
            : null,
        );
      };
      const making = newKeyForm(site, 'register-new', 'Make my key and save it', async (secret) => {
        session.createKey();
        let bytes;
        try {
          bytes = await session.exportKey(secret, secret);
        } catch (error) {
          session.forgetKey(); // never keep a key that has no file
          throw error;
        }
        return { files: [{ name: KEY_FILE, bytes }], after: sendLine };
      });
      return h(
        'div',
        {},
        site.heading(listOpen ? 'Register to vote' : 'Your place on the voter list', lead),
        h('p', { class: 'booth-title' }, summary.title),
        listOpen
          ? [
              h('section', {}, h('h2', {}, 'Make a key'), h('p', {}, 'You need the file and its password to vote. If you lose either one, you cannot vote with this key, and nobody can get it back.'), making),
              h('section', {}, h('details', {}, h('summary', {}, 'I already have a key file'), h('p', {}, 'You can use the same key in several elections. Ballots in different elections cannot be linked through it.'), open)),
            ]
          : ['setup', 'ready', 'open'].includes(summary.status)
            ? h('section', {}, open)
            : site.link('About this election', 'election', id, { class: 'button' }),
        site.checks(summary.checks),
      );
    },
    'Loading the election…',
  );
  return done;
}

// -- check a receipt -------------------------------------------------------------------------------------------

export function check(site) {
  const { h } = site;
  const node = h('div', { class: 'wrap page narrow' }, site.heading('Check your ballot', 'Your receipt finds your ballot on the chain, and this page checks that it is really there.'));
  const done = { title: 'Check your ballot', node };
  if (site.client === null) {
    node.append(site.needNetwork());
    return done;
  }
  const answer = h('div', { role: 'status' });
  const look = async (receipt) => {
    site.fill(answer, h('p', { class: 'waiting' }, 'Looking for your ballot…'));
    const here = site.stillHere();
    try {
      const report = await site.session.checkReceipt(receipt);
      if (!here()) return;
      site.fill(answer, reportBox(site, report), report.found ? opened(site, receipt) : null);
    } catch (error) {
      if (here()) site.fill(answer, site.problem(error));
    }
  };
  const read = (text) => decodeReceipt(text.trim());

  if (site.receipts.length > 0) {
    const cast = h('section', {});
    const drawCast = () =>
      site.fill(
        cast,
        h('h2', {}, 'Cast since you opened this page'),
        site.receipts.length === 0 ? h('p', {}, 'This page has forgotten them.') : null,
        h('ul', { class: 'tickets' }, site.receipts.map((item) => h('li', { class: 'ticket' }, h('h3', {}, item.title), h('p', { class: 'ticket-facts' }, item.sure ? 'The node took this ballot.' : 'The answer of the node was lost.'), site.button('Look for this ballot', () => look(item.receipt), { primary: true })))),
        // On a shared device the next person should not find a receipt here.
        site.receipts.length === 0 ? null : site.button('Forget these receipts', () => { site.receipts.length = 0; site.fill(answer); drawCast(); }, { small: true }),
      );
    drawCast();
    node.append(cast);
  }
  const file = h('input', { id: 'receipt-file', type: 'file', accept: '.json,application/json' });
  const text = h('textarea', { id: 'receipt-text', rows: '4', spellcheck: 'false', autocapitalize: 'none', autocomplete: 'off' });
  node.append(
    h(
      'section',
      {},
      site.receipts.length > 0 ? h('h2', {}, 'Another receipt') : null,
      site.field('Your receipt file', file),
      site.button('Check this file', async () => look(read(new TextDecoder().decode(await site.chosen(file, 'your receipt file')))), { primary: site.receipts.length === 0 }),
      h('details', {}, h('summary', {}, 'Paste the receipt as text'), site.field('Text of the receipt', text), site.button('Check this text', () => {
        if (text.value.trim() === '') throw new FlowError('Paste the text of your receipt first.');
        return look(read(text.value));
      })),
    ),
    answer,
    h('p', { class: 'hint' }, 'The node learns which ballot you ask about. The command line program can check a receipt against your own copy of the chain.'),
  );
  return done;
}

/** After the count, in elections that publish rankings: how this ballot was opened.  Only on request. */
function opened(site, receipt) {
  const { h } = site;
  const place = h('div', { role: 'status' });
  return h(
    'details',
    {},
    h('summary', {}, 'See how this ballot was opened'),
    h('p', {}, 'Only after the count, and only in elections that publish rankings. Make sure nobody is looking at your screen.'),
    site.button(
      'Show the ranking on this ballot',
      async () => {
        const client = site.requireClient();
        const election = await client.election(receipt.electionId);
        if (election.config.ballotMode !== 'encrypted_ranking') throw new FlowError('This election opens only the totals. No single ballot is ever opened.');
        if (election.status !== 'tallied') throw new FlowError('The ballots of this election are not counted yet.');
        const image = await client.keyImage(receipt.electionId, receipt.keyImage);
        if (image.recorded !== true || image.ballotIndex === null) throw new FlowError('The node did not prove which ballot is yours, so nothing is shown.');
        const { data } = await client.electionView('positions', receipt.electionId, image.ballotIndex + 1, 1);
        const item = Array.isArray(data.items) ? data.items.find((one) => one.position === image.ballotIndex + 1) : null;
        if (!item) throw new FlowError('The node did not send this ballot.');
        const names = election.config.candidates;
        site.fill(
          place,
          Array.isArray(item.opened)
            ? item.opened.length === 0
              ? h('p', {}, 'It was opened as a blank ballot.')
              : h('div', { class: 'paper' }, h('ol', { class: 'ballot', 'aria-label': 'Your ballot as it was opened' }, item.opened.map((choice, i) => h('li', { class: 'choice choice-ranked' }, h('span', { class: 'oval oval-filled', 'aria-hidden': 'true' }, String(i + 1)), h('span', { class: 'choice-name' }, names[choice] ?? 'unknown')))))
            : h('p', {}, 'It could not be read as a ranking and counted as spoiled.'),
          h('p', { class: 'hint' }, "This is the node's word. The audit program proves it."),
        );
      },
      { working: 'Looking…' },
    ),
    place,
  );
}
