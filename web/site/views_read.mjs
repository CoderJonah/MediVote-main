// The screens for looking: the front page, the elections, one election, its
// result, and its public record.

import { explainedResult, summariseResult } from '../ui/result.mjs';
import { renderSections } from '../ui/dom.mjs';
import { FlowError } from '../ui/session.mjs';
import { combine } from '../js/medivote/api.mjs';
import { firstChoices, fitsOnALine, middleVoter, recount } from './count.mjs';
import { comparisons, roundsTable, threeWaysPicture, voterLine } from './pictures.mjs';
import { practiceControls } from './practice_controls.mjs';
import { FAILURES, fromNow, listed, modeOf, plural, ruleOf, statusOf, when } from './words.mjs';

const ORDER = ['open', 'closed', 'ready', 'setup', 'tallied', 'failed'];

const chip = (site, status) => site.h('span', { class: `status status-${status}` }, statusOf(status).label);

// -- the front page -------------------------------------------------------------------------

export function home(site) {
  const { h } = site;
  const toPractice = () => site.go('elections');
  const row = (title, line, link) => h('li', {}, h('h3', {}, title), h('p', {}, line), link);
  return {
    title: 'Ranked voting you can check',
    node: h(
      'div',
      { class: 'home' },
      h(
        'section',
        { class: 'hero' },
        h(
          'div',
          { class: 'wrap hero-grid' },
          h(
            'div',
            {},
            h('h1', { tabindex: '-1' }, 'Ranked voting you can check yourself'),
            h('p', { class: 'lead' }, 'Put the choices in your order. Your ballot is sealed on your own device, and anyone can count the election again.'),
            h('div', { class: 'row' }, site.isPractice ? site.link('See the practice elections', 'elections', null, { class: 'button primary' }) : site.practiceButton('Try a practice election', toPractice), site.isPractice ? null : site.link('See elections', 'elections', null, { class: 'button' })),
          ),
          threeWaysPicture(site),
        ),
      ),
      h(
        'section',
        { class: 'band' },
        h(
          'div',
          { class: 'wrap' },
          h('h2', {}, 'What you can do here'),
          h(
            'ul',
            { class: 'doors' },
            row('Vote', 'Open your key, rank the choices, read your ballot back and cast it.', site.link('Find your election', 'elections')),
            row('Check your ballot', 'Use your receipt to find your ballot on the chain and see that it was signed in.', site.link('Check a receipt', 'check')),
            row('Read a result', 'See who beats whom, round by round, and count the rankings again on your own device.', site.link('See counted elections', 'elections')),
            row('Run an election', 'Write the question, choose the counting rule, add the voters and follow each step.', site.link('Start organizing', 'organize')),
          ),
        ),
      ),
      h(
        'section',
        { class: 'band band-ink' },
        h(
          'div',
          { class: 'wrap' },
          h('h2', {}, 'Where your ballot goes'),
          h(
            'ol',
            { class: 'journey' },
            h('li', {}, h('h3', {}, 'It is sealed on your device'), h('p', {}, 'Your ranking is encrypted before anything is sent. The key to open it is split between several trustees.')),
            h('li', {}, h('h3', {}, 'It is signed by a group'), h('p', {}, 'The signature proves that one voter in your group cast it, and does not say which one. Each voter can sign once.')),
            h('li', {}, h('h3', {}, 'It joins the public record'), h('p', {}, 'Several computers check the ballot and sign the block it is in. You get a receipt that finds it again.')),
            h('li', {}, h('h3', {}, 'It is opened after voting ends'), h('p', {}, 'The trustees open the ballots together. The count follows a rule that was fixed before the first vote.')),
          ),
          h('p', {}, site.link('How it works, in plain words', 'how')),
        ),
      ),
    ),
  };
}

// -- the list of elections ---------------------------------------------------------------------

export function elections(site) {
  const { h } = site;
  const place = h('div', {});
  const title = site.isPractice ? 'Practice elections' : 'Elections';
  const node = h('div', { class: 'wrap page' }, site.heading(title, site.isPractice ? 'Made-up questions and made-up voters. Try everything: nothing here counts, and nothing leaves this page.' : null), place);
  if (site.client === null) {
    site.fill(place, site.needNetwork());
    return { title, node };
  }
  const draw = async () => {
    const { elections: list } = await site.requireClient().elections();
    if (list.length === 0) return h('p', { class: 'empty' }, 'There are no elections on this chain yet. ', site.link('Create one', 'organize-new'));
    const known = list.filter((item) => typeof item.election_id === 'string' && /^[0-9a-f]{64}$/.test(item.election_id));
    const groups = ORDER.map((status) => [status, known.filter((item) => item.status === status)]).filter(([, items]) => items.length > 0);
    const other = known.filter((item) => !ORDER.includes(item.status));
    if (other.length > 0) groups.push(['unknown', other]);
    return h(
      'div',
      {},
      groups.map(([status, items]) =>
        h('section', { class: 'group' }, h('h2', {}, chip(site, status), h('span', { class: 'group-line' }, statusOf(status).line)), h('ul', { class: 'tickets' }, items.map((item) => ticket(site, item)))),
      ),
    );
  };
  site.show(place, draw, 'Loading the elections…');
  return { title, node };
}

function ticket(site, item) {
  const { h } = site;
  const note = site.isPractice ? site.practice.notes.get(item.election_id) : null;
  const times =
    item.status === 'open' ? `Closes ${when(item.closes_at_ms)}` : item.status === 'ready' || item.status === 'setup' ? `Opens ${when(item.opens_at_ms)}` : `Closed ${when(item.closes_at_ms)}`;
  const main = item.status === 'open' ? ['Vote', 'vote'] : item.status === 'tallied' ? ['See the result', 'result'] : ['Details', 'election'];
  return h(
    'li',
    { class: 'ticket' },
    h('h3', {}, site.link(String(item.title).slice(0, 200), 'election', item.election_id)),
    note ? h('p', { class: 'ticket-note' }, note) : null,
    h('p', { class: 'ticket-facts' }, item.status === 'failed' ? 'No result' : times, h('span', {}, plural(Number(item.ballot_count) || 0, 'ballot'))),
    site.link(main[0], main[1], item.election_id, { class: `button${item.status === 'open' ? ' primary' : ''}`, 'aria-label': `${main[0]}: ${String(item.title).slice(0, 200)}` }),
  );
}

// -- one election ---------------------------------------------------------------------------------

/** The phases of an election as a list, each done, under way or still to come, in words. */
export function phases(site, view) {
  const { h } = site;
  const { config, status } = view;
  const trustees = config.trustees.length;
  const failed = status === 'failed';
  const over = status === 'closed' || status === 'tallied';
  const states = [
    ['The election is on the chain', 'done', `Its question, choices and counting rule cannot be changed any more.`],
    ['The trustees make the key', view.ceremonyComplete ? 'done' : 'now', view.ceremonyComplete ? `${plural(trustees, 'trustee')} made it together. Any ${config.threshold} of them can open the ballots.` : `${view.ready} of ${trustees} trustees have finished.`],
    ['The registrar fills and closes the voter list', view.rollSealed ? 'done' : 'now', view.rollSealed ? `${plural(view.rollCount ?? 0, 'voter')} on the list${view.ringSizes.length > 0 ? `, in ${plural(view.ringSizes.length, 'group')}` : '. The groups are not made yet'}.` : `${plural(view.rollCount ?? 0, 'voter')} on the list so far.`],
    ['Voting', status === 'open' ? 'now' : over ? 'done' : 'later', `${when(config.opensAtMs)} to ${when(config.closesAtMs)}.${view.ballotCount ? ` ${plural(view.ballotCount, 'ballot')} cast.` : ''}`],
    ['The trustees open the ballots', status === 'closed' ? 'now' : status === 'tallied' ? 'done' : 'later', status === 'closed' ? countingLine(view) : status === 'tallied' ? 'Done.' : `It takes ${config.threshold} of ${trustees} trustees.`],
    ['The result', status === 'tallied' ? 'done' : 'later', status === 'tallied' ? 'It is on the chain.' : 'The chain counts by itself once the ballots are open.'],
  ];
  const word = { done: 'Done', now: 'Under way', later: 'Still to come' };
  return h(
    'ol',
    { class: 'phases' },
    states.map(([name, state, line]) => {
      const shown = failed && state !== 'done' ? 'never' : state;
      return h('li', { class: `phase phase-${shown}` }, h('span', { class: 'oval', 'aria-hidden': 'true' }), h('div', {}, h('h3', {}, name, h('span', { class: 'phase-state' }, shown === 'never' ? 'Not reached' : word[state])), h('p', {}, line)));
    }),
  );
}

function countingLine(view) {
  const { combined, positions } = view.decryption;
  const { threshold } = view.config;
  if (combined === positions && positions > 0) return 'All ballots are open. The count is in the next block.';
  if (view.batchTrustees === null) return `The trustees are sending their parts. ${combined.toLocaleString('en-US')} of ${positions.toLocaleString('en-US')} parts are complete.`;
  return `${view.batchTrustees} of the ${threshold} trustees needed ${view.batchTrustees === 1 ? 'has' : 'have'} done their part.`;
}

const BATCHES = 100;

const ceremonySteps = (data) => [data.hashes, data.commitments, data.shares, data.ready];

/**
 * What changes about an election while it is watched, as one string: the
 * node's short summary, which is all that is asked for every few seconds.
 * The screens load everything again, with the checks, when it changes.
 */
export async function glance(site, id) {
  const { data } = await site.requireClient().view(`/v1/elections/${id}`);
  const more = data.status === 'setup' && data.ceremony_complete !== true ? ceremonySteps((await site.requireClient().electionView('ceremony', id)).data) : 0;
  const parts = data.status === 'closed' ? (await site.requireClient().electionView('decryption', id, 0, 1)).data.batch_count : 0;
  return JSON.stringify([data.status, data.ballot_count, data.roll_count, data.roll_sealed, data.ceremony_complete, data.ring_sizes?.length, data.decryption, more, parts]);
}

/** Everything the election screen and the organizer's screen show about an election. */
export async function loadElectionView(site, id) {
  const client = site.requireClient();
  const election = await client.election(id);
  const bad = election.checks.find((item) => item.ok === false);
  if (bad) throw new FlowError(`Do not use this node for this election. A check failed: ${bad.what} (${bad.detail}).`);
  const { data: raw } = await client.view(`/v1/elections/${id}`);
  const count = (value) => (Number.isSafeInteger(value) && value >= 0 ? value : 0);
  let ready = 0;
  if (raw.ceremony_complete === true) ready = election.config.trustees.length;
  else if (election.status === 'setup' || election.status === 'failed') ready = count((await client.electionView('ceremony', id)).data.ready);
  let batchTrustees = null;
  if (election.status === 'closed') {
    const { data } = await client.electionView('decryption', id, 0, BATCHES);
    // A full page is not all of them: then nothing is said about who has finished.
    batchTrustees = Array.isArray(data.batches) && data.batches.length < BATCHES ? new Set(data.batches.map((batch) => batch.trustee)).size : null;
  }
  return {
    ...election,
    ceremonyComplete: raw.ceremony_complete === true,
    ready,
    batchTrustees,
    deadlines: raw.deadlines ?? {},
    decryption: { combined: count(raw.decryption?.combined), positions: count(raw.decryption?.positions) },
  };
}

export function election(site, id) {
  const { h } = site;
  const place = h('div', {});
  const node = h('div', { class: 'wrap page' }, h('p', { class: 'back' }, site.link('All elections', 'elections')), place);
  if (site.client === null) {
    site.fill(place, site.heading('Election'), site.needNetwork());
    return { title: 'Election', node };
  }
  let shown = '';
  const load = async () => {
    const seen = await glance(site, id);
    const view = await loadElectionView(site, id);
    shown = seen;
    return draw(view);
  };
  const refresh = async () => {
    const here = site.stillHere();
    const seen = await glance(site, id);
    if (!here() || seen === shown) return;
    const view = await loadElectionView(site, id);
    if (!here()) return;
    shown = seen;
    site.fill(place, draw(view));
    site.announce(`Updated. ${statusOf(view.status).label}. ${plural(view.ballotCount ?? 0, 'ballot')}.`);
  };
  function draw(view) {
    const { config, status } = view;
    const say = statusOf(status);
    const failure = status === 'failed' ? (FAILURES[view.failure?.reason] ?? 'The node gives no reason this page knows.') : null;
    const actions = {
      open: [site.link('Vote', 'vote', id, { class: 'button primary' })],
      tallied: [site.link('See the result', 'result', id, { class: 'button primary' })],
      setup: [site.link('Register to vote', 'register', id, { class: 'button primary' })],
      ready: [site.link('Check that my key is on the list', 'register', id, { class: 'button' })],
    }[status] ?? [];
    return h(
      'div',
      {},
      h('header', { class: 'page-head' }, h('p', {}, chip(site, status)), h('h1', { tabindex: '-1' }, config.title), h('p', { class: 'lead' }, failure ?? say.line)),
      h('div', { class: 'row' }, actions, site.link('Public record', 'record', id, { class: 'button' }), status === 'tallied' || status === 'failed' ? null : site.link('Organizer tools', 'manage', id, { class: 'button' }), site.isPractice && ['setup', 'closed'].includes(status) ? site.link('Be a trustee', 'trustee', id, { class: 'button' }) : null),
      practiceControls(site, id, refresh),
      h(
        'div',
        { class: 'columns' },
        h('section', {}, h('h2', {}, 'Where it stands'), phases(site, view)),
        h(
          'section',
          {},
          h('h2', {}, 'What is being decided'),
          h('ol', { class: 'choices' }, config.candidates.map((name) => h('li', {}, name))),
          site.facts([
            ['Counting rule', h('span', {}, h('b', {}, ruleOf(config.tallyRule).name), h('br'), ruleOf(config.tallyRule).line)],
            ['What is published', h('span', {}, h('b', {}, modeOf(config.ballotMode).name), h('br'), modeOf(config.ballotMode).line)],
            ['Ranking', config.allowTruncation ? 'You may rank all the choices, some of them, or none.' : 'You must rank every choice.'],
            ['Trustees', `${listed(config.trustees.map((trustee, i) => trustee.name || `Trustee ${i + 1}`))}. Any ${config.threshold} of them together can open the ballots.`],
            ['Election id', site.code(id)],
          ]),
          site.checks([...view.checks, { what: 'the status, the ballots and the number of voters', ok: null, detail: "these are the node's own words" }]),
        ),
      ),
    );
  }
  const here = site.stillHere();
  site.show(place, load, 'Loading the election…').then((worked) => {
    if (worked && here()) site.poll(refresh);
  });
  return { title: 'Election', node };
}

// -- the result --------------------------------------------------------------------------------------

export function result(site, id) {
  const { h } = site;
  const place = h('div', {});
  const node = h('div', { class: 'wrap page' }, h('p', { class: 'back' }, site.link('Back to the election', 'election', id)), place);
  if (site.client === null) {
    site.fill(place, site.heading('Result'), site.needNetwork());
    return { title: 'Result', node };
  }
  site.show(place, () => drawResult(site, id), 'Loading the result…');
  return { title: 'Result', node };
}

/** Every ranking the trustees opened, in ballot order, without the ballots that held none.  The node's word. */
export async function openedRankings(client, id) {
  const rankings = [];
  for (let first = 1; ; first += 512) {
    const { data } = await client.electionView('positions', id, first, 512);
    if (!Array.isArray(data.items)) throw new FlowError('The node sent no opened ballots.');
    for (const item of data.items) if (Array.isArray(item.opened)) rankings.push(item.opened);
    if (!Number.isSafeInteger(data.positions) || first + 512 >= data.positions) return rankings;
  }
}

/** In a sentence or two: do the two best-known ways of counting pick the same choice, and which one decided? */
export function agreement(raw, names) {
  const name = (choice) => (Number.isSafeInteger(choice) ? (names[choice] ?? null) : null);
  const winner = name(raw.winner);
  const best = name(raw.condorcet_winner);
  const runoff = name(raw.irv_winner);
  const beats = best === null ? 'No choice beats all the others one to one.' : `${best} beats every other choice one to one.`;
  let more = '';
  if (runoff === null) more = 'There is no instant runoff to compare with, because this election never opens a single ranking.';
  else if (runoff === best) more = 'An instant runoff picks it too.';
  else if (runoff === winner) more = `${runoff} wins the instant runoff${best === null ? '' : ', which decides here'}.`;
  else more = `An instant runoff of the same ballots would pick ${runoff}. The rule for this election was fixed before anyone voted.`;
  const other = winner !== null && winner !== best && winner !== runoff ? ` This election's own rule picks ${winner}.` : '';
  return `${beats} ${more}${other}`;
}

async function drawResult(site, id) {
  const { h } = site;
  const client = site.requireClient();
  const election = await client.election(id);
  const bad = election.checks.find((item) => item.ok === false);
  if (bad) throw new FlowError(`Do not rely on this node. A check failed: ${bad.what} (${bad.detail}).`);
  const { config } = election;
  const names = Array.from(config.candidates);
  const head = (lead) => h('header', { class: 'page-head' }, h('p', {}, chip(site, election.status)), h('h1', { tabindex: '-1' }, config.title), h('p', { class: 'lead' }, lead));
  if (election.result === null) {
    const line = election.status === 'failed' ? (FAILURES[election.failure?.reason] ?? 'This election was called off.') : 'There is no result yet. It appears here once enough trustees have opened the ballots.';
    return h('div', {}, head(line), site.link('Follow the election', 'election', id, { class: 'button' }));
  }
  const raw = election.result;
  const summary = summariseResult(raw, names);
  if (!summary.ok) throw new FlowError(summary.problem);
  const winner = Number.isSafeInteger(raw.winner) ? raw.winner : null;
  const rule = ruleOf(config.tallyRule);
  const proof = election.checks.filter((item) => item.what.startsWith('the result'));
  const ranked = config.ballotMode === 'encrypted_ranking';

  const parts = [head(winner === null ? 'Nobody won: no counted ballot ranked anything.' : null)];
  if (winner !== null) {
    parts.push(
      h(
        'section',
        { class: 'winner', 'aria-label': 'The winner' },
        h('span', { class: 'oval oval-filled', 'aria-hidden': 'true' }, '1'),
        h('div', {}, h('p', { class: 'winner-name' }, names[winner]), h('p', {}, `Counting rule: ${rule.name}. ${plural(raw.counted ?? raw.ballots, 'ballot')} counted${raw.spoiled > 0 ? `, ${raw.spoiled} could not be read as a ranking` : ''}.`)),
      ),
    );
  }
  parts.push(...summary.warnings.map((text) => site.box('bad', 'Do not rely on this result', h('p', {}, text))));
  if (raw.ballots === 0) return h('div', {}, parts, h('p', {}, 'No ballots were cast.'));
  if (combine(proof) !== true) parts.push(site.box('warn', 'This result could not be verified', h('p', {}, "This page is taking the node's word for it. See the checks at the end.")));
  parts.push(h('p', { class: 'agreement' }, agreement(raw, names)));

  // The explanation the node wrote, shown only when its numbers are the ones of this result.
  let explained = null;
  try {
    const answer = await client.explanation(id);
    if (answer.found) explained = explainedResult(answer.explanation, raw, names);
  } catch (error) {
    explained = null;
  }

  let rankings = null;
  if (ranked) {
    try {
      rankings = await openedRankings(client, id);
    } catch (error) {
      rankings = null;
    }
  }

  // Only when every opened ballot really fits on the line of the choices as listed.
  if (rankings !== null && fitsOnALine(rankings, names.length)) {
    const first = firstChoices(rankings, names.length);
    const middle = middleVoter(first);
    parts.push(
      h(
        'section',
        {},
        h('h2', {}, 'The voter in the middle'),
        h('p', {}, `Every ballot in this election fits on one line, in the order of the choices. ${middle === null ? 'The two voters in the middle disagree.' : `The middle one of the ${plural(rankings.length, 'voter')} put ${names[middle.choice]} first.`}`),
        voterLine(site, { labels: names, counts: first, winner, showMiddle: true }),
      ),
    );
  }

  parts.push(h('section', {}, h('h2', {}, 'Head to head'), h('p', {}, 'Each pair is compared on its own. A ballot counts for whichever of the two it ranks higher.'), comparisons(site, names, raw.pairwise, winner)));

  if (rankings !== null) {
    const again = recount(rankings, raw, names.length);
    if (again.runoff.rounds.length > 0) {
      const decides = config.tallyRule === 'irv' || (config.tallyRule === 'condorcet_irv' && raw.condorcet_winner === null);
      parts.push(
        h(
          'section',
          {},
          h('h2', {}, 'Instant runoff, round by round'),
          h('p', {}, decides ? 'This count decided the election.' : 'Shown for comparison. It did not decide this election.'),
          roundsTable(site, names, again.runoff.rounds, 'Votes in each round. The choice with the fewest goes out.'),
          again.runoff.undecided ? h('p', {}, "Two choices tied for last place in the final round shown. The chain broke the tie with the election's seed, which this page does not repeat.") : null,
        ),
      );
    }
    const place = h('div', { role: 'status' });
    parts.push(
      h(
        'section',
        {},
        h('h2', {}, 'Count it again here'),
        h('p', {}, `Your device can add up the ${plural(rankings.length, 'published ranking')} itself and compare the outcome with the chain.`),
        site.button('Count on this device', async () => {
          const fresh = await openedRankings(site.requireClient(), id);
          const own = recount(fresh, raw, names.length);
          site.fill(
            place,
            own.same
              ? site.box('good', 'Same result', h('p', {}, `Your device counted ${plural(fresh.length, 'ranking')} and got the same head-to-head table${own.runoff.undecided ? '' : ', the same instant runoff'}${own.winnerChecked ? ' and the same winner' : ''}. The rankings themselves came from the node.`))
              : site.box('bad', 'The count does not agree', h('p', {}, `Your device got something else for: ${own.differs.join('; ')}. Do not rely on this node; ask another one.`)),
          );
        }, { working: 'Counting…' }),
        place,
        h('details', {}, h('summary', {}, 'Show every ranking'), rankingsTable(site, names, rankings)),
      ),
    );
  }

  if (explained?.ok) {
    parts.push(
      h(
        'section',
        {},
        h('h2', {}, 'The full explanation'),
        h('p', {}, 'Written by the counting software and sent by the node. Its numbers were compared with the result on the chain and are the same; its sentences are not checked.'),
        h('details', {}, h('summary', {}, 'Read it'), h('div', { class: 'explanation' }, wrapTables(site, renderSections(site.doc, explained.sections, 'h3')))),
      ),
    );
  }
  parts.push(h('section', {}, h('h2', {}, 'What was checked'), site.checks(election.checks), h('p', {}, 'A full audit checks every ballot and every step. ', site.link('See the public record', 'record', id))));
  return h('div', { class: 'result' }, parts);
}

const wrapTables = (site, nodes) => nodes.map((node) => (String(node.tagName).toLowerCase() === 'table' ? site.h('div', { class: 'scroll', tabindex: '0', role: 'region', 'aria-label': 'Table' }, node) : node));

function rankingsTable(site, names, rankings) {
  const { h } = site;
  const groups = new Map();
  for (const ranking of rankings) {
    const key = JSON.stringify(ranking);
    groups.set(key, (groups.get(key) ?? 0) + 1);
  }
  const rows = [...groups.entries()].map(([key, count]) => [JSON.parse(key), count]).sort((a, b) => b[1] - a[1]);
  const shown = rows.slice(0, 200);
  return h(
    'div',
    { class: 'scroll', tabindex: '0', role: 'region', 'aria-label': 'Rankings' },
    h(
      'table',
      { class: 'rankings' },
      h('caption', {}, `Rankings, the most common first${rows.length > shown.length ? ` (200 of ${rows.length} different ones)` : ''}`),
      h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Ballots'), h('th', { scope: 'col' }, 'Ranking, best first'))),
      h('tbody', {}, shown.map(([ranking, count]) => h('tr', {}, h('td', {}, String(count)), h('td', { class: 'words' }, ranking.length === 0 ? 'Blank: nothing ranked' : ranking.map((choice) => names[choice] ?? '?').join(' › '))))),
    ),
  );
}

// -- the public record ------------------------------------------------------------------------------------

const BALLOTS_PER_PAGE = 20; // one ballot can be 71 kB; a page of 20 always fits in an answer this page reads

export function record(site, id) {
  const { h } = site;
  const place = h('div', {});
  const node = h('div', { class: 'wrap page' }, h('p', { class: 'back' }, site.link('Back to the election', 'election', id)), place);
  if (site.client === null) {
    site.fill(place, site.heading('Public record'), site.needNetwork());
    return { title: 'Public record', node };
  }
  site.show(
    place,
    async () => {
      const client = site.requireClient();
      const view = await loadElectionView(site, id);
      const [ceremony, roll, decryption] = await Promise.all([client.electionView('ceremony', id), client.view(`/v1/elections/${id}/roll?keys=0`), client.electionView('decryption', id, 0, BATCHES)]);
      const trustees = Array.isArray(ceremony.data.trustees) ? ceremony.data.trustees : [];
      const openedBy = new Set((decryption.data.batches ?? []).map((batch) => batch.trustee));
      const yes = (value) => (value ? 'Yes' : 'No');
      const ballots = h('div', {});
      ballotPage(site, id, ballots, 0);
      return h(
        'div',
        {},
        site.heading('Public record', view.config.title),
        h('p', {}, 'Everything here can be read by anyone. The lists are what the node says; the definition, the key and the result are checked against blocks signed by the validators.'),
        h(
          'section',
          {},
          h('h2', {}, 'Trustees'),
          h(
            'div',
            { class: 'scroll', tabindex: '0', role: 'region', 'aria-label': 'Trustees' },
            h(
              'table',
              {},
              h('caption', {}, `Any ${view.config.threshold} of ${trustees.length} can open the ballots`),
              h('thead', {}, h('tr', {}, ['Trustee', 'Committed', 'Revealed', 'Sent shares', 'Proved share', 'Opened ballots'].map((text) => h('th', { scope: 'col' }, text)))),
              h('tbody', {}, trustees.map((trustee) => h('tr', {}, h('th', { scope: 'row' }, trustee.name || `Trustee ${trustee.index}`), h('td', {}, yes(trustee.commitment_hash)), h('td', {}, yes(trustee.commitment)), h('td', {}, yes(trustee.shares)), h('td', {}, yes(trustee.ready)), h('td', {}, yes(openedBy.has(trustee.index)))))),
            ),
          ),
        ),
        h(
          'section',
          {},
          h('h2', {}, 'Voter list'),
          site.facts([
            ['Voters', String(roll.data.count)],
            ['Closed', yes(roll.data.sealed === true)],
            ['Groups', roll.data.ring_sizes?.length > 0 ? `${roll.data.ring_sizes.length}, of ${listed([...new Set(roll.data.ring_sizes)].sort((a, b) => a - b).map(String))} voters` : 'Not made yet'],
            ['Fingerprint of the list', site.code(roll.data.digest)],
          ]),
          h('p', {}, 'The list holds public keys, not names. The registrar knows whose key is whose.'),
        ),
        h('section', {}, h('h2', {}, 'Ballots'), ballots),
        h(
          'section',
          {},
          h('h2', {}, 'Check everything yourself'),
          h('p', {}, 'The audit program works through the whole election again: every signature, every proof, the count. It needs a copy of a node\'s blocks, the genesis file and nothing else.'),
          site.copyBlock(`medivote audit export --store NODE_DIR/blocks --genesis genesis.json --election ${id} --out record.json`, 'On a machine with a node\'s blocks'),
          site.copyBlock('medivote audit verify --genesis genesis.json record.json', 'On any machine'),
        ),
        h('section', {}, h('h2', {}, 'Definition'), site.facts([['Election id', site.code(id)], ['Created in block', String(view.createdHeight ?? 'unknown')], ['Registrar', site.code(hexOf(view.config.registrar))], ['Election key', view.electionKey === null ? 'Not made yet' : site.code(view.electionKey.toHex())]]), site.checks(view.checks)),
      );
    },
    'Loading the public record…',
  );
  return { title: 'Public record', node };
}

const hexOf = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');

function ballotPage(site, id, place, start) {
  const { h } = site;
  return site.show(
    place,
    async () => {
      const { data } = await site.requireClient().electionView('ballots', id, start, BALLOTS_PER_PAGE);
      const count = Number.isSafeInteger(data.count) ? data.count : 0;
      if (count === 0) return h('p', { class: 'empty' }, 'No ballots yet.');
      const items = Array.isArray(data.ballots) ? data.ballots : [];
      return h(
        'div',
        {},
        h(
          'div',
          { class: 'scroll', tabindex: '0', role: 'region', 'aria-label': 'Ballots' },
          h(
            'table',
            {},
            h('caption', {}, `Ballots ${start + 1} to ${start + items.length} of ${count}, in the order they arrived`),
            h('thead', {}, h('tr', {}, ['Ballot', 'Group', 'Mark on the receipt'].map((text) => h('th', { scope: 'col' }, text)))),
            h('tbody', {}, items.map((item) => h('tr', {}, h('th', { scope: 'row' }, String(item.index + 1)), h('td', {}, String(item.ring_index + 1)), h('td', {}, site.code(String(item.key_image)))))),
          ),
        ),
        h(
          'div',
          { class: 'row' },
          start > 0 ? site.button('Earlier ballots', () => ballotPage(site, id, place, Math.max(0, start - BALLOTS_PER_PAGE))) : null,
          start + BALLOTS_PER_PAGE < count ? site.button('Later ballots', () => ballotPage(site, id, place, start + BALLOTS_PER_PAGE)) : null,
        ),
      );
    },
    'Loading the ballots…',
  );
}
