// The organizer's screens: what the roles do, a new election, the voter list,
// and making key files.
//
// The site can do the administrator's and the registrar's part, because each
// is a signed message.  The trustees' part (the election key, the groups, the
// opening of the ballots) has a screen of its own, views_trustee.mjs.

import { canonicalBytes, fromHex, toHex } from '../js/medivote/codec.mjs';
import { ElectionConfig, MODE_PAIRWISE, NONCE_BYTES, RULES as RULE_NAMES, TrusteeInfo, ruleNeedsRankings } from '../js/medivote/election.mjs';
import { Point, randomBytes } from '../js/medivote/group.mjs';
import { decodeKeyFile } from '../js/medivote/keyfile.mjs';
import { RollEntry, maxRingMembers, minRingMembers, rollDigest, rollKeyId, verifyPossession } from '../js/medivote/roll.mjs';
import { VoterKey } from '../js/medivote/keyfile.mjs';
import { FlowError } from '../ui/session.mjs';
import { practiceControls } from './practice_controls.mjs';
import { PRACTICE_RULES } from './practice.mjs';
import { RoleKey, electionCreateTx, makeTransportKey, rollAddTx, rollSealTx } from './roles.mjs';
import { listed, modeOf, plural, ruleOf, statusOf, when } from './words.mjs';
import { trusteeDoor } from './trustee.mjs';
import { glance, loadElectionView, phases } from './views_read.mjs';
import { trusteeCommand } from './views_trustee.mjs';
import { newKeyForm } from './views_vote.mjs';

const ADD_AT_ONCE = 100; // roll entries in one transaction, as `medivote election roll-add` sends them
const FULL_WORK_LIMIT = 2000; // a chain that allows this much work in a block can count any valid election

// -- the front door ------------------------------------------------------------------------------

export function organize(site) {
  const { h } = site;
  const role = (name, who, line, action) => h('li', {}, h('h3', {}, name), h('p', { class: 'who' }, who), h('p', {}, line), action);
  return {
    title: 'Run an election',
    node: h(
      'div',
      { class: 'wrap page' },
      site.heading('Run an election', 'Three jobs, held by different people. Together they make sure that no single person decides who votes, reads the ballots, or changes the count.'),
      site.box('warn', 'Not for a real election yet', h('p', {}, 'The software has had no outside review. Use it to learn, to test and to practice. ', site.link('Read the limits', 'safety'))),
      h('div', { class: 'row' }, site.link('Write a new election', 'organize-new', null, { class: 'button primary' }), site.link('Make key files', 'keys', null, { class: 'button' }), site.link('Pick an election to manage', 'elections', null, { class: 'button' })),
      h(
        'section',
        {},
        h('h2', {}, 'Who does what'),
        h(
          'ul',
          { class: 'doors' },
          role('Administrator', 'Named in the genesis file of the network', 'Puts the election on the chain: the question, the choices, the counting rule, the dates and the trustees. None of it can be changed afterwards.', site.link('Write a new election', 'organize-new')),
          role('Registrar', 'Named in the election', 'Decides who may vote. Checks each voter, adds their key to the list, and closes the list.', site.link('Pick an election', 'elections')),
          role('Trustees', 'Named in the election, with how many must act together', 'Make the election key together, sort the voters into groups, and open the ballots when voting is over. Each of them does it on their own computer, never on a shared website.', h('p', { class: 'row' }, site.link('Pick an election', 'elections'), site.link('Make trustee keys', 'keys'))),
        ),
      ),
      h(
        'section',
        {},
        h('h2', {}, 'In what order'),
        h(
          'ol',
          { class: 'plain-steps' },
          h('li', {}, h('b', {}, 'Make the keys.'), ' The registrar and each trustee make their own and send you only the public part.'),
          h('li', {}, h('b', {}, 'Put the election on the chain.'), ' Leave enough time before the opening for the next two steps. If they are not finished by then, the election is called off.'),
          h('li', {}, h('b', {}, 'The trustees make the election key, and the registrar fills and closes the voter list.'), ' These two can go on at the same time. Then the trustees sort the voters into groups.'),
          h('li', {}, h('b', {}, 'Voting opens and closes by itself,'), ' at the times you chose. Nobody can close it early or keep it open.'),
          h('li', {}, h('b', {}, 'The trustees open the ballots,'), ' and the chain counts them.'),
          h('li', {}, h('b', {}, 'Anyone audits it.'), ' The public record holds everything that is needed to check the election from start to end.'),
        ),
      ),
    ),
  };
}

// -- a new election ----------------------------------------------------------------------------------

export function organizeNew(site) {
  const { h } = site;
  const node = h('div', { class: 'wrap page narrow' }, h('p', { class: 'back' }, site.link('Run an election', 'organize')));
  const title = 'Write a new election';
  if (site.client === null) {
    node.append(site.heading(title), site.needNetwork());
    return { title, node };
  }
  let kept = site.kept.get('new-election');
  if (kept === undefined) {
    kept = electionForm(site);
    site.kept.set('new-election', kept);
  }
  site.onLeave(kept.leave);
  node.append(kept.node);
  return { title, node };
}

const pad2 = (value) => String(value).padStart(2, '0');
/** Milliseconds as the value of an `<input type="datetime-local">`, in the reader's own time zone. */
export function localInputValue(ms) {
  const date = new Date(ms);
  return `${date.getFullYear()}-${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}T${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
}
export function msFromLocalInput(value) {
  const ms = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(value) ? new Date(value).getTime() : NaN;
  if (!Number.isSafeInteger(ms)) throw new FlowError('Fill in the date and the time.');
  return ms;
}

/** Trustees from lines of JSON, one per line, as the key screen of this site makes them. */
export function parseTrustees(text) {
  const lines = text.split('\n').map((line) => line.trim()).filter((line) => line !== '');
  return lines.map((line, i) => {
    try {
      const trustee = TrusteeInfo.fromObj(JSON.parse(line));
      trustee.validate();
      return trustee;
    } catch (error) {
      throw new FlowError(`Trustee line ${i + 1} is not complete. Each line has a name, a sign_key and a transport_key.`);
    }
  });
}

function electionForm(site) {
  const { h } = site;
  const DAY = 86400000;
  const start = Math.ceil(site.now() / 3600000) * 3600000 + 7 * DAY;
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone ?? 'your time zone';
  const title = site.input('new-title', 'text', { maxlength: '200', spellcheck: 'true', autocapitalize: 'sentences' });
  const choices = h('ol', { class: 'choice-inputs' });
  let made = 0;
  const addChoice = (value = '') => {
    made += 1;
    const input = site.input(`new-choice-${made}`, 'text', { maxlength: '100', 'aria-label': 'Choice', spellcheck: 'true', autocapitalize: 'sentences', value });
    const row = h('li', {}, input, h('button', { type: 'button', class: 'move', 'aria-label': 'Remove this choice', on: { click: () => { if (choices.children.length > 2) { row.remove(); choices.lastElementChild.querySelector('input').focus(); } else input.value = ''; } } }, h('span', { 'aria-hidden': 'true' }, '×')));
    choices.append(row);
    return input;
  };
  addChoice();
  addChoice();
  addChoice();
  const names = () => Array.from(choices.querySelectorAll('input')).map((input) => input.value.trim()).filter((name) => name !== '');

  const modes = ['encrypted_ranking', 'pairwise'].map((mode, i) => h('input', { type: 'radio', name: 'new-mode', id: `new-mode-${mode}`, value: mode, checked: i === 0, disabled: site.isPractice && mode === 'pairwise' }));
  const mode = () => (modes[1].checked ? 'pairwise' : 'encrypted_ranking');
  const rule = h('select', { id: 'new-rule' });
  const ruleLine = h('p', { class: 'hint', id: 'new-rule-hint' });
  rule.setAttribute('aria-describedby', 'new-rule-hint');
  const partial = h('input', { type: 'checkbox', id: 'new-partial', checked: true });
  const drawRules = () => {
    const before = rule.value;
    const usable = RULE_NAMES.filter((name) => (mode() === MODE_PAIRWISE ? !ruleNeedsRankings(name) : true) && (!site.isPractice || PRACTICE_RULES.includes(name)));
    // The rule the software recommends (docs/TALLY_RULES.md) stands first; the rest in the order of words.mjs.
    site.fill(rule, usable.map((name) => h('option', { value: name }, ruleOf(name).name)));
    rule.value = usable.includes(before) ? before : usable.includes('condorcet_irv') ? 'condorcet_irv' : usable[0];
    site.fill(ruleLine, ruleOf(rule.value).line);
    partial.disabled = mode() === MODE_PAIRWISE;
    if (partial.disabled) partial.checked = false;
  };
  for (const radio of modes) radio.addEventListener('change', drawRules);
  rule.addEventListener('change', () => site.fill(ruleLine, ruleOf(rule.value).line));
  drawRules();

  const opens = site.input('new-opens', 'datetime-local', { value: localInputValue(start) });
  const closes = site.input('new-closes', 'datetime-local', { value: localInputValue(start + 2 * DAY) });
  const registrar = site.input('new-registrar', 'text', { maxlength: '64', class: 'mono' });
  const trustees = h('textarea', { id: 'new-trustees', rows: '4', spellcheck: 'false', autocapitalize: 'none', autocomplete: 'off', class: 'mono' });
  const threshold = site.input('new-threshold', 'number', { min: '1', max: '32', inputmode: 'numeric', value: '2' });
  const group = site.input('new-group', 'number', { min: '2', max: '256', inputmode: 'numeric', value: '32' });
  const review = h('div', { class: 'review' });
  const password = site.input('new-admin-password', 'password', { autocomplete: 'current-password' });
  let nonce = randomBytes(NONCE_BYTES);

  const whole = (input, what) => {
    const value = Number(input.value);
    if (!Number.isSafeInteger(value) || input.value.trim() === '') throw new FlowError(`${what} is a whole number.`);
    return value;
  };
  const read = () => {
    if (title.value.trim() === '') throw new FlowError('Write the question first.');
    if (names().length < 2) throw new FlowError('An election needs at least two choices.');
    let registrarKey;
    try {
      registrarKey = fromHex(registrar.value.trim().toLowerCase(), 32);
    } catch (error) {
      throw new FlowError("The registrar's public key is 64 characters, each 0 to 9 or a to f.");
    }
    const people = parseTrustees(trustees.value);
    if (people.length === 0) throw new FlowError('Name at least one trustee.');
    const config = new ElectionConfig({
      chainId: site.network.chainId,
      title: title.value.trim(),
      candidates: names(),
      ballotMode: mode(),
      tallyRule: rule.value,
      allowTruncation: partial.checked,
      opensAtMs: msFromLocalInput(opens.value),
      closesAtMs: msFromLocalInput(closes.value),
      registrar: registrarKey,
      trustees: people,
      threshold: whole(threshold, 'The number of trustees who must act together'),
      ringSize: whole(group, 'The group size'),
      nonce,
    });
    config.validate();
    if (config.opensAtMs <= site.now()) throw new FlowError('The opening time has already passed.');
    return config;
  };

  const showReview = () => {
    const config = read();
    const id = toHex(config.electionId);
    const file = h('div', {});
    const bytes = canonicalBytes(config.toObj());
    const warnings = [];
    if (config.threshold === 1) warnings.push('One trustee alone can read every ballot, at any time.');
    if (config.trustees.length > 1 && config.threshold === config.trustees.length) warnings.push('Every trustee is needed for the count. If one is missing after voting closes, there is no result.');
    if (config.trustees.length === 1) warnings.push('There is only one trustee, so nobody shares the key to the ballots.');
    if (config.opensAtMs - site.now() < 6 * 3600000) warnings.push('Voting opens in less than six hours. The trustees and the registrar have to finish before that, or the election is called off.');
    if (config.ringSize < 8) warnings.push('The groups are small, so a ballot hides among few voters.');
    const canCreate = site.network.workLimit >= FULL_WORK_LIMIT;
    site.fill(
      review,
      h('h2', { tabindex: '-1' }, 'Read it once more'),
      h('p', {}, h('b', {}, 'Once this is on the chain, nothing in it can be changed.'), ' That includes the dates, the counting rule and the trustees.'),
      h('div', { class: 'paper' }, h('p', { class: 'booth-title' }, config.title), h('ol', { class: 'choices' }, config.candidates.map((name) => h('li', {}, name)))),
      site.facts([
        ['Counting rule', `${ruleOf(config.tallyRule).name}. ${ruleOf(config.tallyRule).line}`],
        ['What is published', modeOf(config.ballotMode).line],
        ['Ranking', config.allowTruncation ? 'Voters may leave choices out.' : 'Voters must rank every choice.'],
        ['Voting', `${when(config.opensAtMs)} to ${when(config.closesAtMs)}`],
        ['Trustees', `${listed(config.trustees.map((trustee, i) => trustee.name || `Trustee ${i + 1}`))}. Any ${config.threshold} together can open the ballots.`],
        ['Groups', `About ${config.ringSize} voters each (${minRingMembers(config.ringSize)} to ${maxRingMembers(config.ringSize)}). With fewer voters than ${config.ringSize} there is one group of all of them.`],
        ['Election id', site.code(id)],
      ]),
      warnings.length > 0 ? site.box('warn', 'Think about this first', h('ul', {}, warnings.map((line) => h('li', {}, line)))) : null,
      canCreate ? createHere(config, id) : site.box('note', 'Create this one with the command', h('p', {}, 'This network allows less work in a block than usual. The medivote command works out whether this election could be counted here before it creates it.')),
      h(
        'details',
        { open: !canCreate },
        h('summary', {}, 'Use the medivote command instead'),
        h('p', {}, 'Save the definition and have the administrator run this on their own machine.'),
        site.button('Save the definition', () => site.save('election.json', bytes, file)),
        file,
        site.copyBlock('medivote election create --node http://NODE:PORT --genesis genesis.json --config election.json --key-file admin-key.json', 'Command'),
      ),
    );
    review.querySelector('h2').focus();
  };

  const createHere = (config, id) => {
    const file = h('input', { id: 'new-admin-file', type: 'file', accept: '.json,.key,application/json' });
    const create = async (key) => {
      if (!site.network.admins.includes(key.publicHex)) throw new FlowError('This key is not an administrator of this network. The administrators are named in its genesis file.');
      await site.sendAndWait(await electionCreateTx(config, key));
      await site.requireClient().election(id); // it is really there
      nonce = randomBytes(NONCE_BYTES); // the next one is another election, even with the same words
      site.kept.delete('new-election');
      site.go('manage', id);
    };
    if (site.isPractice) return h('div', { class: 'practice-panel' }, h('p', {}, 'In practice you hold the administrator’s key.'), site.button('Put it on the practice chain', () => create(site.practice.admin), { primary: true, working: 'Creating…' }));
    return h(
      'div',
      { class: 'sign-here' },
      h('h3', {}, 'Create it with the administrator’s key'),
      site.field('Administrator key file', file),
      site.field('Password of the key file', password),
      site.button(
        'Sign and create the election',
        async () => {
          const bytes = await site.chosen(file, 'the administrator’s key file');
          const secret = password.value;
          password.value = '';
          await create(await RoleKey.decrypt(bytes, secret, 'admin'));
        },
        { primary: true, working: 'Creating…' },
      ),
      h('p', { class: 'hint' }, 'The key is opened on this device, signs this one election, and is forgotten.'),
    );
  };

  const fillPractice = () => {
    registrar.value = site.practice.registrar.publicHex;
    trustees.value = site.practice.trustees.map((trustee) => JSON.stringify(trustee)).join('\n');
    if (title.value === '') {
      title.value = 'Where should the new bench go?';
      const inputs = Array.from(choices.querySelectorAll('input'));
      ['By the pond', 'Under the oak', 'At the bus stop'].forEach((name, i) => (inputs[i] ?? addChoice()).value = name);
    }
    group.value = '8';
  };

  const node = h(
    'div',
    {},
    site.heading('Write a new election', 'Nothing is sent until you have read it back at the end.'),
    site.isPractice ? h('div', { class: 'practice-panel' }, h('p', {}, 'Practice has a made-up registrar and three made-up trustees.'), site.button('Fill in an example', fillPractice)) : null,
    h(
      'fieldset',
      {},
      h('legend', {}, 'The question'),
      site.field('Question or title', title, 'Up to 200 characters. Voters see it on the ballot.'),
      h('div', { class: 'field' }, h('span', { class: 'label', id: 'new-choices-label' }, 'Choices'), h('p', { class: 'hint' }, 'Between 2 and 64. Each voter can list them in a random order.'), choices, h('button', { type: 'button', class: 'button small', on: { click: () => addChoice().focus() } }, 'Add a choice')),
    ),
    h(
      'fieldset',
      {},
      h('legend', {}, 'The count'),
      h('div', { class: 'field', role: 'radiogroup', 'aria-label': 'What is published' }, h('span', { class: 'label' }, 'What is published'), modes.map((radio) => h('div', { class: 'option' }, radio, h('label', { for: radio.getAttribute('id') }, h('b', {}, modeOf(radio.value).name), h('span', {}, radio.disabled ? 'Not available in practice.' : modeOf(radio.value).line))))),
      h('div', { class: 'field' }, h('label', { for: 'new-rule' }, 'Counting rule'), rule, ruleLine, h('p', { class: 'hint' }, 'Different rules can elect different winners from the same ballots, so choose before anyone votes. ', site.link('Compare them', 'how'))),
      h('div', { class: 'option' }, partial, h('label', { for: 'new-partial' }, h('b', {}, 'Voters may leave choices out'), h('span', {}, 'Without this, a ballot has to rank every choice.'))),
    ),
    h(
      'fieldset',
      {},
      h('legend', {}, 'The dates'),
      site.field('Voting opens', opens, `In your time zone, ${zone}.`),
      site.field('Voting closes', closes, 'It closes by itself. Nobody can close it early.'),
    ),
    h(
      'fieldset',
      {},
      h('legend', {}, 'The people'),
      site.field('Registrar’s public key', registrar, 'The registrar makes it on the key screen and sends it to you.'),
      site.field('Trustees, one line each', trustees, 'Each trustee makes their line on the key screen. The order is the order of their numbers.'),
      site.field('How many trustees must act together', threshold, 'More makes it harder to read ballots in secret. Fewer makes it easier to finish the count.'),
      site.field('Group size', group, 'How many voters each ballot hides among. A larger group hides better, and each ballot takes longer to make and check.'),
      h('p', {}, site.link('Make key files', 'keys')),
    ),
    site.button('Read it back', showReview, { primary: true }),
    review,
  );
  return { node, leave: () => { password.value = ''; } };
}

// -- one election, for the people who run it -----------------------------------------------------------------

/** Registration lines from what was pasted: one JSON object per line, or one JSON list.  `[{number, entry | problem}]`. */
export function parseRegistrations(text) {
  const trimmed = text.trim();
  if (trimmed === '') return [];
  let items = null;
  try {
    const whole = JSON.parse(trimmed);
    items = Array.isArray(whole) ? whole : [whole];
  } catch (error) {
    items = trimmed.split('\n').filter((line) => line.trim() !== '').map((line) => {
      try {
        return JSON.parse(line);
      } catch (problem) {
        return undefined;
      }
    });
  }
  return items.map((item, i) => {
    try {
      return { number: i + 1, entry: RollEntry.fromObj(item) };
    } catch (error) {
      return { number: i + 1, problem: 'is not a registration line' };
    }
  });
}

/** Check each line for this election and against the list: what can be added, and what is wrong with the rest. */
export async function sortRegistrations(items, electionId, listedKeys, rest = async () => {}) {
  const onList = new Map(listedKeys.map((hex) => [hex.slice(2), hex]));
  const good = [];
  const problems = [];
  let already = 0;
  for (const [i, { number, entry, problem }] of items.entries()) {
    if (i % 10 === 9) await rest(i);
    if (problem) {
      problems.push(`Line ${number} ${problem}.`);
      continue;
    }
    const hex = entry.public.toHex();
    const name = toHex(rollKeyId(entry.public));
    if (!verifyPossession(entry.public, entry.proof, electionId)) problems.push(`Line ${number} was made for another election, or it was changed on the way.`);
    else if (onList.get(name) === hex) already += 1;
    else if (onList.has(name)) problems.push(`Line ${number} is a second form of a key that is already there, so it cannot be added.`);
    else {
      onList.set(name, hex);
      good.push(entry);
    }
  }
  return { good, already, problems };
}

export function manage(site, id) {
  const { h } = site;
  const place = h('div', {});
  const node = h('div', { class: 'wrap page' }, h('p', { class: 'back' }, site.link('About this election', 'election', id)), place);
  const title = 'Organizer tools';
  if (site.client === null) {
    site.fill(place, site.heading(title), site.needNetwork());
    return { title, node };
  }
  const status = h('div', {});
  const work = h('div', { class: 'columns' });
  let registrar = null; // the registrar's key while this screen is open
  let shown = '';
  let stage = '';
  site.onLeave(() => { registrar = null; });

  const stageOf = (view) => JSON.stringify([view.status, view.rollSealed, view.ceremonyComplete, view.ringSizes.length > 0]);
  const draw = (view) => {
    site.fill(status, practiceControls(site, id, refresh), h('section', {}, h('h2', {}, 'Where it stands'), phases(site, view), deadline(view)));
    // What is being typed is left alone unless the election moved on.
    if (stageOf(view) !== stage) {
      stage = stageOf(view);
      site.fill(work, listSection(view), trusteeSection(view));
    }
  };
  async function refresh() {
    const here = site.stillHere();
    const seen = await glance(site, id);
    if (!here() || seen === shown) return;
    const view = await loadElectionView(site, id);
    if (!here()) return;
    shown = seen;
    draw(view);
  }

  const deadline = (view) => {
    const names = { ceremony: 'The trustees must finish the key', ring_seed: 'The trustees must sort the voters into groups', decryption: 'The trustees must open the ballots' };
    const due = Object.entries(names).filter(([key]) => Number.isSafeInteger(view.deadlines?.[key]));
    if (due.length === 0) return null;
    return h('div', {}, due.map(([key, line]) => h('p', { class: 'deadline' }, `${line} by block ${view.deadlines[key].toLocaleString('en-US')}. The chain is at block ${view.viewHeight.toLocaleString('en-US')}. After that the election is called off.`)));
  };

  // The registrar's part.
  const listSection = (view) => {
    const heading = h('h2', {}, 'The voter list');
    if (view.status === 'failed') return null;
    if (view.rollSealed) return h('section', {}, heading, h('p', {}, `Closed, with ${plural(view.rollCount ?? 0, 'voter')}. Nobody can be added or removed.`));
    if (view.status !== 'setup') return null;
    const body = h('div', {});
    const drawBody = () => {
      if (registrar === null) site.fill(body, openRegistrar());
      else site.fill(body, h('p', { class: 'key-open' }, site.isPractice ? 'You are the practice registrar.' : 'The registrar’s key is open on this screen.', site.isPractice ? null : h('button', { type: 'button', class: 'button small', on: { click: () => { registrar = null; drawBody(); } } }, 'Put it away')), adder(view), closer(view));
    };
    const openRegistrar = () => {
      const file = h('input', { id: 'registrar-file', type: 'file', accept: '.json,.key,application/json' });
      const password = site.input('registrar-password', 'password', { autocomplete: 'current-password' });
      return h(
        'div',
        {},
        h('p', {}, 'Only the registrar named in this election can add voters.'),
        site.field('Registrar key file', file),
        site.field('Password of the key file', password),
        site.button(
          'Open the registrar’s key',
          async () => {
            const bytes = await site.chosen(file, 'the registrar’s key file');
            const secret = password.value;
            password.value = '';
            const key = await RoleKey.decrypt(bytes, secret, 'registrar');
            if (key.publicHex !== toHex(view.config.registrar)) throw new FlowError('This is a registrar’s key, but not the one named in this election.');
            registrar = key;
            drawBody();
          },
          { primary: true, working: 'Opening the key…' },
        ),
      );
    };
    if (site.isPractice && site.practice.registrar.publicHex === toHex(view.config.registrar)) registrar = site.practice.registrar;
    drawBody();
    return h('section', {}, heading, body);
  };

  const keysOnList = async () => {
    const { data } = await site.requireClient().electionView('roll', id);
    if (!Array.isArray(data.keys)) throw new FlowError('The node did not send the voter list.');
    return data.keys;
  };

  const adder = (view) => {
    const text = h('textarea', { id: 'roll-lines', rows: '6', spellcheck: 'false', autocapitalize: 'none', autocomplete: 'off', class: 'mono' });
    const file = h('input', { id: 'roll-file', type: 'file', accept: '.json,.txt,application/json,text/plain' });
    file.addEventListener('change', async () => {
      if (file.files?.[0]) text.value = new TextDecoder().decode(await site.env.readFile(file.files[0]));
    });
    const place = h('div', { role: 'status' });
    const check = async () => {
      const items = parseRegistrations(text.value);
      if (items.length === 0) throw new FlowError('Paste at least one registration line.');
      const rest = async (i) => {
        site.fill(place, h('p', { class: 'waiting' }, `Checked ${i} of ${items.length}…`));
        await new Promise((resolve) => site.env.setTimeout(resolve, 0));
      };
      const sorted = await sortRegistrations(items, view.config.electionId, await keysOnList(), rest);
      site.fill(
        place,
        sorted.problems.length > 0 ? site.box('warn', `${plural(sorted.problems.length, 'line')} cannot be used`, h('ul', {}, sorted.problems.slice(0, 50).map((line) => h('li', {}, line)))) : null,
        sorted.already > 0 ? h('p', {}, `${plural(sorted.already, 'key is', 'keys are')} on the list already.`) : null,
        sorted.good.length > 0
          ? h('div', {}, h('p', {}, h('b', {}, `${plural(sorted.good.length, 'new voter')} ready to add.`), ' The proof in each line holds. It does not say who the person is: that is your check.'), site.button(`Add ${plural(sorted.good.length, 'voter')}`, () => add(sorted.good, place, text), { primary: true, working: 'Adding…' }))
          : h('p', {}, 'There is nothing new to add.'),
      );
    };
    return h(
      'div',
      { class: 'task' },
      h('h3', {}, 'Add voters'),
      h('p', {}, 'Each voter sends you one registration line, made for this election. Check who they are your own way before you add them.'),
      site.isPractice ? h('div', { class: 'practice-panel' }, site.button('Make 12 pretend voters', () => { text.value = [...text.value.split('\n').filter((line) => line.trim() !== ''), ...site.practice.pretendVoters(id, 12)].join('\n'); }, { working: 'Making them…' })) : null,
      site.field('Registration lines, one each', text),
      h('details', {}, h('summary', {}, 'Read them from a file'), site.field('File with registration lines', file)),
      site.button('Check the lines', check, { primary: true, working: 'Checking…' }),
      place,
    );
  };

  const add = async (entries, place, text) => {
    const before = (await keysOnList()).length;
    for (let first = 0; first < entries.length; first += ADD_AT_ONCE) {
      await site.sendAndWait(await rollAddTx(site.network.chainId, fromHex(id), entries.slice(first, first + ADD_AT_ONCE), registrar));
    }
    const after = new Set(await keysOnList());
    const missing = entries.filter((entry) => !after.has(entry.public.toHex())).length;
    if (missing > 0) throw new FlowError(`${plural(missing, 'voter is', 'voters are')} still not on the list. Check the lines again and add the rest.`);
    text.value = '';
    site.fill(place, site.box('good', `${plural(entries.length, 'voter')} added`, h('p', {}, `The list had ${before} and now has ${after.size}.`)));
    await refresh();
  };

  const closer = () => {
    const count = site.input('seal-count', 'number', { min: '2', inputmode: 'numeric' });
    const place = h('div', { role: 'status' });
    return h(
      'div',
      { class: 'task' },
      h('h3', {}, 'Close the list'),
      h('p', {}, 'After this nobody can be added, not even by you. The list has to be closed before voting opens, or the election is called off.'),
      site.field('Number of voters that should be on it', count, 'Take it from your own records, not from this page.'),
      site.button(
        'Close the voter list',
        async () => {
          const wanted = Number(count.value);
          if (count.value.trim() === '' || !Number.isSafeInteger(wanted)) throw new FlowError('Fill in how many voters should be on the list.');
          const keys = await keysOnList();
          if (keys.length < 2) throw new FlowError('A voter list needs at least two voters.');
          if (keys.length !== wanted) throw new FlowError(`The list on the chain has ${plural(keys.length, 'voter')}, not ${wanted}. Nothing was closed.`);
          const points = keys.map((hex) => Point.fromHex(hex));
          await site.sendAndWait(await rollSealTx(site.network.chainId, fromHex(id), points, registrar));
          const { data } = await site.requireClient().electionView('roll', id);
          if (data.sealed !== true || data.digest !== toHex(rollDigest(points))) throw new FlowError('The chain does not show this list as closed. Look at the election again before you go on.');
          await refresh();
          site.announce('The voter list is closed.');
        },
        { working: 'Closing…' },
      ),
      place,
    );
  };

  // The trustees' part has its own screen.
  const trusteeSection = (view) => {
    if (view.status === 'failed' || view.status === 'tallied') return null;
    const people = view.config.trustees;
    return h(
      'section',
      {},
      h('h2', {}, 'The trustees'),
      h('p', {}, `${listed(people.map((trustee, i) => trustee.name || `Trustee ${i + 1}`))}. Any ${view.config.threshold} of them can open the ballots.`),
      h('p', {}, site.isPractice ? 'The button at the top does their part for you, or you can be one of them yourself.' : 'Each of them makes the key, sorts the voters and opens the ballots with their own two key files.'),
      h('p', { class: 'row' }, site.link(site.isPractice ? 'Be a trustee' : 'Trustee tools', 'trustee', id, { class: 'button' })),
      h('details', {}, h('summary', {}, 'The same with a command'), h('p', {}, 'Each trustee runs it on their own machine, again and again, until it says there is nothing to do.'), site.copyBlock(trusteeCommand(id), 'For each trustee')),
      site.box('warn', 'The election file has to be backed up', h('p', {}, 'Each trustee saves one file with their first step, and it cannot be made again. A trustee who loses it cannot finish the key or open the ballots.')),
    );
  };

  const here = site.stillHere();
  site.show(
    place,
    async () => {
      shown = await glance(site, id);
      const view = await loadElectionView(site, id);
      draw(view);
      return h('div', {}, h('header', { class: 'page-head' }, h('h1', { tabindex: '-1' }, title), h('p', { class: 'lead' }, `${view.config.title} · ${statusOf(view.status).label}`)), status, work);
    },
    'Loading the election…',
  ).then((worked) => {
    if (worked && here()) site.poll(refresh);
  });
  return { title, node };
}

// -- key files -------------------------------------------------------------------------------------------------

export function keys(site) {
  const { h } = site;
  const unable = site.platformProblem();
  const kinds = {
    voter: {
      name: 'A voter',
      line: 'One key can be used in several elections. To register you also need a line for the election, so it is easier to start there.',
      make: async (password) => {
        const key = VoterKey.generate();
        return { files: [{ name: 'medivote-key.json', bytes: await key.encrypt(password) }], after: () => site.box('good', 'Your key is made', h('p', {}, 'Open the election you want to vote in and choose "Register to vote" to make its registration line.'), site.link('See elections', 'elections')) };
      },
    },
    registrar: { name: 'The registrar', line: 'The registrar adds voters and closes the list. The administrator needs the public key to write the election.', make: (password) => signing('registrar', password, 'Public key for the administrator') },
    trustee: {
      name: 'A trustee',
      line: 'A trustee has two keys, and needs both files for every step. Make them on your own computer.',
      named: true,
      make: async (password, name) => {
        const sign = await RoleKey.generate('trustee-sign');
        const transport = await makeTransportKey(password);
        const line = JSON.stringify({ name, sign_key: sign.publicHex, transport_key: transport.publicHex });
        return {
          files: [{ name: 'trustee-sign.json', bytes: await sign.encrypt(password) }, { name: 'trustee-transport.json', bytes: transport.file }],
          after: () => h('div', {}, h('h2', {}, 'Send this line to the administrator'), h('p', {}, 'Nothing in it is secret.'), site.copyBlock(line, 'Trustee line', { multiline: true })),
        };
      },
    },
    admin: { name: 'An administrator', line: 'Administrators are named in the genesis file when a network is started. A new key does not work on a network that already runs.', make: (password) => signing('admin', password, 'Public key for the genesis file') },
  };
  async function signing(kind, password, label) {
    const key = await RoleKey.generate(kind);
    return { files: [{ name: `${kind}-key.json`, bytes: await key.encrypt(password) }], after: () => site.copyBlock(key.publicHex, label) };
  }

  const form = h('div', {});
  const chosen = (key) => {
    const kind = kinds[key];
    if (key === 'trustee' && trusteeDoor(site) === null) {
      site.fill(
        form,
        site.box('warn', 'Make trustee keys on your own computer', h('p', {}, 'Whoever controls a website could keep a copy of the keys that are made on it, and enough trustees’ keys open every ballot. So this website makes none.')),
        h('p', {}, 'Make them with these two commands, or on this same screen when your own node serves it. In practice you can try it here.'),
        site.copyBlock('medivote keys new --kind trustee-sign --out trustee-sign.json', 'Signing key'),
        site.copyBlock('medivote keys new --kind trustee-transport --out trustee-transport.json', 'Transport key'),
      );
      return;
    }
    const name = kind.named ? site.input('key-name', 'text', { maxlength: '100', autocapitalize: 'words' }) : null;
    site.fill(
      form,
      h('p', {}, kind.line),
      name === null ? null : site.field('Name of the trustee', name, 'Voters see it in the election.'),
      newKeyForm(site, 'key', 'Make the key', (password) => {
        if (name !== null && name.value.trim() === '') throw new FlowError('Fill in the name first.');
        return kind.make(password, name?.value.trim());
      }),
    );
  };
  const radios = Object.entries(kinds).map(([key, kind], i) => h('div', { class: 'option' }, h('input', { type: 'radio', name: 'key-kind', id: `key-kind-${key}`, checked: i === 0, on: { change: () => chosen(key) } }), h('label', { for: `key-kind-${key}` }, h('b', {}, kind.name))));
  chosen('voter');

  const file = h('input', { id: 'key-look-file', type: 'file', accept: '.json,.key,application/json' });
  const looked = h('div', { role: 'status' });
  const kindWords = { voter: "a voter's key", registrar: "a registrar's key", admin: "an administrator's key", 'trustee-sign': "a trustee's signing key", 'trustee-transport': "a trustee's transport key", validator: "a validator's key", node: "a node's key" };
  return {
    title: 'Make key files',
    node: h(
      'div',
      { class: 'wrap page narrow' },
      site.heading('Make key files', 'A key is made on this device and saved as a file that only opens with its password. This site keeps no copy.'),
      unable !== ''
        ? site.box('bad', 'This browser cannot make keys', h('p', {}, unable))
        : h('section', {}, h('fieldset', {}, h('legend', {}, 'Who is it for?'), h('div', { class: 'options' }, radios)), form),
      h(
        'section',
        {},
        h('h2', {}, 'What is in a key file?'),
        site.field('Key file', file),
        site.button('Show what it says', async () => {
          const obj = decodeKeyFile(await site.chosen(file, 'a key file'));
          site.fill(looked, h('p', {}, `It says it is ${kindWords[obj.kind] ?? 'a key of a kind this page does not know'}.`), obj.public ? site.copyBlock(obj.public, 'Public key') : null, h('p', { class: 'hint' }, 'Without the password this is only what the file claims.'));
        }),
        looked,
      ),
    ),
  };
}
