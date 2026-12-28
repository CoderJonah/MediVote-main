// The screens that explain: how it works, its limits, the network, who runs
// the site, and whether this device can vote.  Every statement about the
// software here is one that docs/STATUS.md, docs/PROTOCOL.md or
// docs/THREAT_MODEL.md makes; change them together.

import { ElectionConfig, RULES as RULE_NAMES, TrusteeInfo } from '../js/medivote/election.mjs';
import { baseMul, randomBytes, randomScalar } from '../js/medivote/group.mjs';
import { VoterKey } from '../js/medivote/keyfile.mjs';
import { toHex } from '../js/medivote/codec.mjs';
import { FlowError } from '../ui/session.mjs';
import { middleVoter } from './count.mjs';
import { rankingsOnALine, threeWays, threeWaysPicture, voterLine } from './pictures.mjs';
import { RoleKey } from './roles.mjs';
import { LIMITS, plural, ruleOf } from './words.mjs';

// -- how it works ----------------------------------------------------------------------------------

export function how(site) {
  const { h } = site;
  return {
    title: 'How it works',
    node: h(
      'div',
      { class: 'wrap page' },
      site.heading('How it works', 'Three ideas: a count that can find common ground, a ballot that proves what it must and shows no more, and a record that no single computer can change.'),
      h('nav', { class: 'chips', 'aria-label': 'On this page' }, [['The middle voter', 'how-middle'], ['Ranked choice', 'how-ranked'], ['Secret ballots', 'how-secret'], ['The chain', 'how-chain']].map(([label, id]) => h('button', { type: 'button', class: 'chip', on: { click: () => jump(site, id) } }, label))),
      h(
        'section',
        {},
        h('h2', { id: 'how-middle', tabindex: '-1' }, 'The voter in the middle'),
        h('p', {}, 'Put voters on a line by what they like best, and suppose everyone prefers what is nearer to them. Then the favorite of the voter in the middle wins every one-to-one vote. That is the median voter theorem.'),
        middleMachine(site),
        h('p', {}, 'Opinions do not always fit on one line. Then it can happen that no choice beats all the others, and an election needs a second rule for that case.'),
      ),
      h(
        'section',
        {},
        h('h2', { id: 'how-ranked', tabindex: '-1' }, 'Ranked choice, and how it is counted'),
        h('p', {}, 'You put the choices in order instead of picking one. Several rules can turn those rankings into a winner, and from the same ballots they can pick different ones.'),
        threeWaysPicture(site),
        h(
          'div',
          { class: 'two' },
          h('div', {}, h('h3', {}, ruleOf('irv').name), h('p', {}, ruleOf('irv').line), h('p', {}, 'People like that a winner needs strong first-choice support. The objection is that a choice most voters could accept can drop out early.')),
          h('div', {}, h('h3', {}, ruleOf('condorcet_irv').name), h('p', {}, ruleOf('condorcet_irv').line), h('p', {}, 'People like that no other choice would beat the winner one to one. The objection is that the winner can be few voters’ first choice.')),
        ),
        h('p', {}, 'Neither is the correct one. Which to use is a decision for the people holding the election. They make it before the first vote, and it is part of the election from then on.'),
        h('details', {}, h('summary', {}, 'All the counting rules'), h('dl', { class: 'rules' }, RULE_NAMES.map((name) => h('div', {}, h('dt', {}, ruleOf(name).name), h('dd', {}, ruleOf(name).line))))),
      ),
      h(
        'section',
        {},
        h('h2', { id: 'how-secret', tabindex: '-1' }, 'A secret ballot that proves itself'),
        h('p', {}, 'A zero-knowledge proof convinces someone that a statement is true and tells them nothing else. Your ballot carries such proofs. They say:'),
        h('ul', { class: 'ticks' }, h('li', {}, 'One of the voters in this group signed it. It does not say which one.'), h('li', {}, 'That voter has not signed another ballot in this election. The mark on the ballot would be the same.'), h('li', {}, 'The sealed ranking belongs to this ballot and was not copied from another one.')),
        h('p', {}, 'The ranking itself is encrypted to a key that no one holds alone. The trustees each hold a part, and a set number of them must work together to open the ballots.'),
        h(
          'div',
          { class: 'scroll', tabindex: '0', role: 'region', 'aria-label': 'Who can see what' },
          h(
            'table',
            { class: 'words-table' },
            h('caption', {}, 'Who can see what'),
            h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Who'), h('th', { scope: 'col' }, 'Can see'), h('th', { scope: 'col' }, 'Cannot see'))),
            h(
              'tbody',
              {},
              [
                ['Everyone', 'The voter keys on the list, the sealed ballots, and the result. After the count, the rankings without names, in elections that publish them.', 'Which voter cast which ballot.'],
                ['The registrar', 'Which person has which key on the list.', 'Which ballot is theirs, within the group.'],
                ['Enough trustees together', 'Every ranking, even before voting closes.', 'Which voter in the group cast it.'],
                ['The node you use', 'Your network address and the ballot you send.', 'What is in the ballot, until the ballots are opened.'],
                ['Someone with your key', 'Which ballot is yours.', 'Nothing is hidden from them after the count.'],
              ].map(([who, can, cannot]) => h('tr', {}, h('th', { scope: 'row' }, who), h('td', { class: 'words' }, can), h('td', { class: 'words' }, cannot))),
            ),
          ),
        ),
      ),
      h(
        'section',
        {},
        h('h2', { id: 'how-chain', tabindex: '-1' }, 'A record that no one can quietly change'),
        h('p', {}, 'Ballots go into blocks. Several computers, the validators, check every ballot and sign each block. A block counts only when validators with more than two thirds of the voting power have signed it.'),
        h('p', {}, 'Each block carries the fingerprint of the one before it. Changing an old ballot would change every fingerprint after it, and the signatures would no longer fit.'),
        h('p', {}, 'This page knows the validators from the genesis file of the network and checks their signatures itself. It does not have to believe the node it talks to.'),
        h('p', {}, site.link('See the network', 'network'), ' or ', site.link('read the limits', 'safety'), '.'),
      ),
    ),
  };
}

function jump(site, id) {
  const target = site.doc.getElementById(id);
  target?.scrollIntoView?.();
  target?.focus?.();
}

/** Five places on a line, with voters to add and take away: the middle voter's favorite against the head-to-head winner. */
export function middleMachine(site) {
  const { h } = site;
  const labels = ['A', 'B', 'C', 'D', 'E'];
  let counts = [6, 2, 3, 1, 5];
  const MOST = 12;
  const picture = h('div', {});
  const words = h('p', { class: 'three-words', role: 'status' });
  const numbers = labels.map(() => h('span', { class: 'number' }));
  const minus = labels.map((label, i) => h('button', { type: 'button', class: 'move', 'aria-label': `One voter fewer at ${label}`, on: { click: () => change(i, -1) } }, h('span', { 'aria-hidden': 'true' }, '−')));
  const plus = labels.map((label, i) => h('button', { type: 'button', class: 'move', 'aria-label': `One voter more at ${label}`, on: { click: () => change(i, 1) } }, h('span', { 'aria-hidden': 'true' }, '+')));
  function change(i, by) {
    counts = counts.map((count, k) => (k === i ? Math.min(MOST, Math.max(0, count + by)) : count));
    draw();
  }
  function draw() {
    counts.forEach((count, i) => {
      site.fill(numbers[i], String(count));
      minus[i].disabled = count === 0;
      plus[i].disabled = count === MOST;
    });
    const total = counts.reduce((sum, count) => sum + count, 0);
    const middle = middleVoter(counts);
    if (total === 0) {
      site.fill(picture, voterLine(site, { labels, counts }));
      site.fill(words, 'Add some voters.');
      return;
    }
    const { headToHead, plurality } = threeWays(rankingsOnALine(counts), labels.length);
    site.fill(picture, voterLine(site, { labels, counts, winner: headToHead, showMiddle: true }));
    if (headToHead === null || middle === null) {
      site.fill(words, 'With an even number of voters the middle can fall between two of them. Here two choices tie one to one.');
    } else {
      const same = middle.choice === headToHead ? `The middle voter likes ${labels[middle.choice]} best, and ${labels[headToHead]} beats every other choice one to one.` : `${labels[headToHead]} beats every other choice one to one.`;
      site.fill(words, same, plurality !== null && plurality !== headToHead ? ` ${labels[plurality]} has more first choices, but most voters would rather have ${labels[headToHead]}.` : '');
    }
  }
  draw();
  return h(
    'figure',
    { class: 'three machine' },
    h('figcaption', {}, 'Move voters along the line and watch who wins.'),
    picture,
    h('div', { class: 'steppers' }, labels.map((label, i) => h('div', { class: 'stepper', role: 'group', 'aria-label': `Voters at ${label}` }, plus[i], numbers[i], minus[i]))),
    words,
  );
}

// -- the limits ---------------------------------------------------------------------------------------

export function safety(site) {
  const { h } = site;
  return {
    title: 'What it cannot do',
    node: h(
      'div',
      { class: 'wrap page narrow' },
      site.heading('What it cannot do', 'Read this before you rely on it. Do not hold a real election with it yet.'),
      h('ol', { class: 'limits' }, LIMITS.map(([title, text]) => h('li', {}, h('h2', {}, title), h('p', {}, text)))),
      h(
        'section',
        {},
        h('h2', {}, 'What it does do'),
        h(
          'ul',
          { class: 'ticks' },
          h('li', {}, 'A key can vote once in an election. The chain refuses a second ballot.'),
          h('li', {}, 'Voters who are not on the list cannot vote, and nobody can be added after the list is closed.'),
          h('li', {}, 'The question, the choices, the dates, the trustees and the counting rule are fixed when the election is created. A change would make it another election.'),
          h('li', {}, 'A ballot that is on the chain cannot be taken out or changed unless validators with more than two thirds of the voting power break the rules together.'),
          h('li', {}, 'Anyone can check the whole election afterwards from its public record, with the audit program.'),
        ),
      ),
      h(
        'section',
        {},
        h('h2', {}, 'If you vote on a phone or computer'),
        h('ul', { class: 'ticks' }, h('li', {}, 'Use your own device and a browser that is up to date.'), h('li', {}, 'Keep a second copy of your key file, and do not send it to anyone.'), h('li', {}, 'Vote alone, and check your receipt afterwards.')),
      ),
      h('p', {}, site.link('How it works', 'how')),
    ),
  };
}

// -- the network --------------------------------------------------------------------------------------------

export function network(site) {
  const { h } = site;
  const place = h('div', {});
  const file = h('input', { id: 'genesis-file', type: 'file', accept: '.json,application/json' });
  const address = site.input('node-address', 'url', { value: site.env.origin ?? '', inputmode: 'url' });
  const connected = h('div', { role: 'status' });
  const draw = () => {
    if (site.network === null) {
      site.fill(place, site.config.network === null ? site.box('note', 'No election network is connected yet', h('p', {}, 'This site has not been set up with one. You can start practice, or connect to a node below.')) : site.box('warn', 'The election network cannot be reached', h('p', {}, site.networkProblem)), h('div', { class: 'row' }, site.practiceButton()));
      return;
    }
    const { network: net } = site;
    const height = h('span', {}, h('span', { class: 'waiting' }, 'Asking the node…'));
    site.fill(
      place,
      site.isPractice ? h('p', {}, 'You are in practice. The chain runs inside this page: its four validators are made up, and one of them is switched off on purpose.') : null,
      site.facts([
        ['Network', net.name],
        ['Chain', net.chainId],
        ['Node', site.isPractice ? 'Inside this page' : net.origin],
        ['Newest block', height],
        ['Fingerprint of the genesis file', site.code(net.fingerprint)],
        ['A block needs', `signatures with ${net.genesis.quorumPower} of ${net.genesis.totalPower} votes`],
      ]),
      site.isPractice ? null : h('p', { class: 'hint' }, 'Compare the fingerprint with the one the operator published somewhere else, for example on paper. Everything this page verifies rests on it.'),
      h('h2', {}, 'Validators'),
      h(
        'div',
        { class: 'scroll', tabindex: '0', role: 'region', 'aria-label': 'Validators' },
        h('table', {}, h('caption', {}, 'From the genesis file'), h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Name'), h('th', { scope: 'col' }, 'Votes'), h('th', { scope: 'col' }, 'Public key'))), h('tbody', {}, net.genesis.validators.map((validator, i) => h('tr', {}, h('th', { scope: 'row' }, validator.name || `Validator ${i + 1}`), h('td', {}, String(validator.power)), h('td', {}, site.code(toHex(validator.publicKey))))))),
      ),
    );
    const ask = async () => {
      const status = await site.requireClient().status();
      if (!Number.isSafeInteger(status.height)) return;
      const { header, checks } = await site.requireClient().header(status.height);
      const signed = checks.every((item) => item.ok === true);
      site.fill(height, `${status.height.toLocaleString('en-US')}, ${new Date(header.timeMs).toISOString().replace('T', ' ').slice(0, 19)} UTC. ${signed ? 'Signed by the validators.' : 'Its signatures could not be verified.'}`);
    };
    ask().catch(() => site.fill(height, 'The node gives no answer.'));
    site.poll(ask);
  };
  draw();
  return {
    title: 'The network',
    node: h(
      'div',
      { class: 'wrap page narrow' },
      site.heading('The network', 'Which chain this page is looking at, and who signs its blocks.'),
      place,
      site.isPractice
        ? h('div', { class: 'row' }, site.button('Leave practice', async () => { await site.leavePractice(); site.go('home'); }))
        : h(
            'section',
            {},
            h('details', { open: site.network === null }, h('summary', {}, 'Connect to a node yourself'),
              h('p', {}, 'You need the genesis file of the network. It names the validators, so take it from someone you trust.'),
              site.field('Genesis file', file),
              site.field('Address of the node', address, 'Usually the address of this site. Another address works only if whoever runs this site has allowed it.'),
              site.button('Connect', async () => {
                await site.connectLive(await site.chosen(file, 'the genesis file'), address.value.trim());
                draw();
                site.fill(connected, site.box('good', 'Connected', h('p', {}, 'Compare the fingerprint above with the published one.'), site.link('See the elections', 'elections', null, { class: 'button primary' })));
              }, { primary: true, working: 'Connecting…' }),
              connected,
            ),
          ),
    ),
  };
}

// -- who runs this site ------------------------------------------------------------------------------------------

export function about(site) {
  const { h } = site;
  const { operator, source } = site.config;
  return {
    title: 'Who runs this site',
    node: h(
      'div',
      { class: 'wrap page narrow' },
      site.heading('Who runs this site', operator === null ? 'This copy of the site does not say who runs it. Ask before you vote here.' : null),
      operator === null
        ? null
        : h('p', { class: 'lead' }, `${operator.name} runs this site.${operator.describesItself ? ` It describes itself as ${operator.describesItself}.` : ''}`),
      operator === null ? null : h('p', {}, 'Whoever runs a voting site may care who wins. So here is what depends on trusting them, and what does not.'),
      h('h2', {}, 'What the operator cannot do alone'),
      h('ul', { class: 'nots' }, h('li', {}, 'Change the choices, the dates or the counting rule of an election that exists.'), h('li', {}, 'Change or remove a ballot that is on the chain.'), h('li', {}, 'Cast a ballot with a key that is not on the voter list, or a second one with a key that is.')),
      h('p', { class: 'hint' }, 'The last two hold as long as other people run enough of the validators. The network screen lists them.'),
      h('h2', {}, 'What you have to trust, or check'),
      h(
        'ul',
        { class: 'crosses' },
        h('li', {}, h('b', {}, 'This page.'), ' Whoever controls the site could serve a changed page that looks at your ranking. A copy you run yourself, from the published source, does not have that problem.'),
        h('li', {}, h('b', {}, 'The registrar.'), ' They decide who is on the voter list.'),
        h('li', {}, h('b', {}, 'The trustees.'), ' Enough of them together can read the ballots early. They should come from different sides. This site never asks for a trustee’s key: they work on their own computers.'),
      ),
      h('h2', {}, 'Keeping it neutral'),
      h(
        'ul',
        { class: 'ticks' },
        h('li', {}, 'Ballots, receipts and results show no party name, logo or slogan.'),
        h('li', {}, 'Voters can list the choices in a random order, and no choice is marked at the start.'),
        h('li', {}, 'Every election shows its counting rule before you vote.'),
        operator === null
          ? null
          : h('li', {}, 'The counting rule offered first favors a choice that beats the others one to one, which is often one near the middle. That idea is close to what the operator stands for. Organizers can choose instant runoff or another rule instead.'),
      ),
      h('h2', {}, 'What this site keeps about you'),
      h('p', {}, 'The page sets no cookies, stores nothing in your browser, and loads nothing from other companies. The web server and the node can see your network address, as with any website.'),
      h('div', { class: 'row' }, source === null ? null : h('a', { href: source, rel: 'noreferrer noopener', class: 'button' }, 'Read the source code'), site.link('Test this device', 'device', null, { class: 'button' })),
      site.env.plainPage === false ? null : h('p', { class: 'hint' }, 'There is also ', h('a', { href: 'plain.html' }, 'a plain voting page'), ' that does the same in one long form.'),
    ),
  };
}

// -- can this device vote? --------------------------------------------------------------------------------------------

/** Try every piece a voter needs, with throw-away keys.  Nothing is sent. */
export async function tryDevice(site, tell = () => {}) {
  const lines = [];
  const note = (what, ok, detail = '') => {
    lines.push({ what, ok, detail });
    tell(lines);
  };
  const attempt = async (what, action) => {
    try {
      const detail = await action();
      note(what, true, detail ?? '');
    } catch (error) {
      note(what, false, error instanceof FlowError ? error.message : 'It did not work here.');
    }
    await new Promise((resolve) => site.env.setTimeout(resolve, 20));
  };
  const time = async (action) => {
    const start = Date.now();
    const value = await action();
    return [value, Date.now() - start];
  };
  await attempt('Secure random numbers and encryption', () => {
    const problem = site.platformProblem();
    if (problem !== '') throw new FlowError(problem);
  });
  await attempt('Checking the signatures of validators', async () => {
    const key = await RoleKey.generate('admin');
    if ((await key.signTx('device', 'election_create', {})).signature.length !== 64) throw new Error('no signature');
  });
  await attempt('Opening a key file', async () => {
    const [, ms] = await time(async () => {
      const bytes = await VoterKey.generate().encrypt('only for this test');
      await VoterKey.decrypt(bytes, 'only for this test');
    });
    return `${(ms / 2000).toFixed(1)} seconds`;
  });
  await attempt('Sealing a ballot in a group of 32', async () => {
    const people = Array.from({ length: 32 }, () => VoterKey.generate());
    const signer = await RoleKey.generate('registrar');
    const trustee = await RoleKey.generate('trustee-sign');
    const bytes = (hex) => Uint8Array.from(hex.match(/../g), (pair) => parseInt(pair, 16));
    const config = new ElectionConfig({ chainId: 'device', title: 'Test', candidates: ['One', 'Two', 'Three'], ballotMode: 'encrypted_ranking', tallyRule: 'condorcet_irv', allowTruncation: true, opensAtMs: 1, closesAtMs: 2, registrar: bytes(signer.publicHex), trustees: [new TrusteeInfo('Test', bytes(trustee.publicHex), baseMul(randomScalar()))], threshold: 1, ringSize: 32, nonce: randomBytes(16) });
    const [, ms] = await time(() => people[5].castBallot(config, baseMul(randomScalar()), [people.map((person) => person.publicKey)], [2, 0, 1]));
    return `${(ms / 1000).toFixed(1)} seconds`;
  });
  return lines;
}

export function device(site) {
  const { h } = site;
  const place = h('div', { role: 'status' });
  const view = site.platform;
  const size = () => (view.innerWidth ? `${view.innerWidth} by ${view.innerHeight}` : 'unknown');
  return {
    title: 'Test this device',
    node: h(
      'div',
      { class: 'wrap page narrow' },
      site.heading('Test this device', 'This tries everything a voter needs, with throw-away keys. Nothing is sent.'),
      site.button(
        'Start the test',
        async () => {
          const draw = (lines, done = false) =>
            site.fill(
              place,
              h('ul', { class: 'checks' }, lines.map((line) => h('li', { class: line.ok ? 'check-yes' : 'check-no' }, h('b', {}, line.ok ? 'Works' : 'Does not work'), ` ${line.what}${line.detail ? `: ${line.detail}` : ''}`))),
              done
                ? [
                    lines.every((line) => line.ok) ? site.box('good', 'This device can vote', h('p', {}, 'Everything a voter needs works in this browser.')) : site.box('bad', 'This device cannot vote', h('p', {}, 'Try a current version of Chrome, Edge, Firefox or Safari.')),
                    site.copyBlock([...lines.map((line) => `${line.ok ? 'ok' : 'NO'}  ${line.what}${line.detail ? ` (${line.detail})` : ''}`), `Screen ${size()}`].join('\n'), 'Report', { multiline: true }),
                  ]
                : h('p', { class: 'waiting' }, 'Testing…'),
            );
          draw([]);
          draw(await tryDevice(site, draw), true);
        },
        { primary: true, working: 'Testing…' },
      ),
      place,
    ),
  };
}

export function notFound(site) {
  return { title: 'Not found', node: site.h('div', { class: 'wrap page narrow' }, site.heading('This screen does not exist', 'The link may be cut off.'), site.h('div', { class: 'row' }, site.link('Go to the start', 'home', null, { class: 'button primary' }), site.link('See elections', 'elections', null, { class: 'button' }))) };
}
