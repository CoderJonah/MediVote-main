// The trustee's screen: their steps in one election, from the election key to
// the opening of the ballots.  What each step does, and what is checked before
// a key is used, is in trustee.mjs; so is why this screen takes real keys only
// on the trustee's own computer (`trusteeDoor`).

import { MODE_PAIRWISE } from '../js/medivote/election.mjs';
import { practiceControls } from './practice_controls.mjs';
import { RoleKey } from './roles.mjs';
import { TrusteeWork, openTransportKey, trusteeDoor } from './trustee.mjs';
import { glance, loadElectionView } from './views_read.mjs';
import { newKeyForm } from './views_vote.mjs';
import { plural, statusOf } from './words.mjs';

const STATE_FILE = 'trustee-election.json';

/** `[name of the step, what it is, words on the button, words while it runs]`, by the names trustee.mjs uses. */
const STEPS = Object.freeze({
  hash: ['Lock in your part', 'Your device has picked a secret. This puts a fingerprint of it on the chain, so that no trustee can change theirs after seeing the others.', 'Lock in my part', 'Locking it in…'],
  commit: ['Publish the public half', 'Every trustee has locked in. Now the public half of your secret goes on the chain. The secret half stays in your election file.', 'Publish the public half', 'Publishing…'],
  shares: ['Send the sealed pieces', 'Every other trustee gets one piece of your secret, sealed so that only they can open it.', 'Send the pieces', 'Sealing and sending…'],
  ready: ['Check the pieces you got', 'This opens the pieces that were sealed for you, checks each one, and proves to the chain that you hold your share of the key. If a piece is bad, it reports who sent it, and that ends the election.', 'Check them and prove my share', 'Checking…'],
  groups: ['Help sort the voters', 'The voter list is closed. Your share helps make the random number that sorts the voters into groups. It comes out the same whichever trustees take part, so none of them can steer it.', 'Add my part', 'Adding your part…'],
  open: ['Open the ballots', '', 'Open my part of the ballots', 'Opening…'],
});

/** The command that does the same steps, for one election. */
export const trusteeCommand = (id) => `medivote election trustee-step --node http://NODE:PORT --genesis genesis.json --election ${id} --key-file trustee-sign.json --transport-key-file trustee-transport.json --state-file ${STATE_FILE}`;

/** Why a website takes no trustee's key, and what to do instead. */
export function ownComputerOnly(site, id) {
  const { h } = site;
  return h(
    'section',
    {},
    site.box(
      'warn',
      'Do your part on your own computer',
      h('p', {}, 'This website does not take a trustee’s key. Whoever runs a website can change it, and if all the trustees used this one, whoever controls it could collect their keys and read every ballot.'),
      h('p', {}, 'The same screens open safely when your own computer serves them, because then nobody else can change them.'),
    ),
    h('h2', {}, 'How to open them'),
    h(
      'ol',
      { class: 'plain-steps' },
      h('li', {}, h('b', {}, 'Run a node of this network'), ' on the computer that has your key files. It does not have to be a validator.'),
      h('li', {}, h('b', {}, 'Let it serve this site.'), ' In its config.json, set rpc.static_dir to the web folder that came with the program, and start it again.'),
      h('li', {}, h('b', {}, 'Open the node’s own address in your browser,'), ' the one that starts with http://127.0.0.1, with this at the end:', site.copyBlock(`/#trustee-${id}`, 'End of the address')),
    ),
    h('details', {}, h('summary', {}, 'Or use the command'), h('p', {}, 'It does the same steps with the same files. Run it again and again until it says there is nothing to do.'), site.copyBlock(trusteeCommand(id), 'For each trustee')),
    h('div', { class: 'row' }, site.practiceButton('Try it in practice', () => site.go('elections'))),
  );
}

export function trustee(site, id) {
  const { h } = site;
  const place = h('div', {});
  const title = 'Trustee tools';
  const node = h('div', { class: 'wrap page' }, h('p', { class: 'back' }, site.link('Organizer tools', 'manage', id)), place);
  if (site.client === null) {
    site.fill(place, site.heading(title), site.needNetwork());
    return { title, node };
  }
  const door = trusteeDoor(site);
  const { practice } = site;
  const controls = h('div', {});
  const body = h('div', {});
  let work = null; // the trustee with their keys open, while this screen is showing
  let seen = '';
  let shown = ''; // which step is on the screen, so that a form is not drawn anew under somebody's hands

  const leave = () => {
    if (work !== null && door === 'practice') practice.leaveChair(id, work.index, work.handBack());
    work = null;
    shown = '';
  };
  site.onLeave(leave);

  const start = async (signKey, transportSecret) => {
    const next = new TrusteeWork({ client: site.requireClient(), idHex: id, chainId: site.network.chainId, workLimit: site.network.workLimit, signKey, transportSecret, send: (tx) => site.sendAndWait(tx) });
    await next.open();
    return next;
  };

  // -- opening the keys ----------------------------------------------------------------------------

  const chairs = (view) => {
    const free = practice.practiceTrustees(id);
    if (free.length === 0 || ['failed', 'tallied'].includes(view.status)) return null;
    return h(
      'section',
      {},
      h('h2', {}, 'Play a trustee'),
      h('p', {}, `This election has ${plural(view.config.trustees.length, 'trustee')}, and any ${view.config.threshold} of them can open the ballots. Pick the one you want to be. The other practice trustees do their part when you have done yours.`),
      h('div', { class: 'row' }, free.map(({ index, name }) => site.button(`Be ${name}`, async () => {
        const { signKey, transportSecret, kept } = practice.takeChair(id, index);
        try {
          work = await start(signKey, transportSecret);
          if (kept !== null) work.useSession(kept);
        } catch (error) {
          practice.leaveChair(id, index);
          throw error;
        }
        await draw();
      }, { working: 'Opening…' }))),
    );
  };

  const keyFiles = () => {
    const sign = h('input', { id: 'trustee-sign-file', type: 'file', accept: '.json,.key,application/json' });
    const transport = h('input', { id: 'trustee-transport-file', type: 'file', accept: '.json,.key,application/json' });
    const password = site.input('trustee-password', 'password', { autocomplete: 'current-password' });
    return h(
      'div',
      {},
      site.field('Signing key file', sign, 'It was saved as trustee-sign.json.'),
      site.field('Transport key file', transport, 'It was saved as trustee-transport.json.'),
      site.field('Password of both files', password),
      site.button('Open my keys', async () => {
        const files = [await site.chosen(sign, 'your signing key file'), await site.chosen(transport, 'your transport key file')];
        const secret = password.value;
        const here = site.stillHere();
        const signKey = await RoleKey.decrypt(files[0], secret, 'trustee-sign');
        const next = await start(signKey, await openTransportKey(files[1], secret));
        password.value = '';
        if (!here()) return;
        work = next;
        await draw();
      }, { primary: true, working: 'Opening your keys…' }),
    );
  };

  const entrance = (view) =>
    door === 'practice'
      ? h('div', {}, chairs(view), h('details', {}, h('summary', {}, 'I made my own trustee keys'), h('p', {}, 'If you wrote your own trustee line into this practice election, open those two files here.'), keyFiles()))
      : door === 'own'
        ? h('section', {}, h('h2', {}, 'Open your keys'), h('p', {}, 'This page was loaded from this computer, so it can take a trustee’s keys. They stay in this page and are forgotten when you leave it.'), keyFiles())
        : ownComputerOnly(site, id);

  // -- the election file --------------------------------------------------------------------------------

  const openFile = (label, id_, after = null) => {
    const file = h('input', { id: `${id_}-file`, type: 'file', accept: '.json,application/json' });
    const password = site.input(`${id_}-password`, 'password', { autocomplete: 'current-password' });
    return h(
      'div',
      {},
      site.field('Election file', file, `It was saved as ${STATE_FILE}.`),
      site.field('Password of the election file', password),
      site.button(label, async () => {
        const bytes = await site.chosen(file, 'your election file');
        const secret = password.value;
        const mine = work;
        await mine.loadState(bytes, secret);
        password.value = '';
        if (work !== mine) return;
        after?.();
        await draw();
      }, { primary: true, working: 'Opening the file…' }),
    );
  };

  const fileStep = (made) => {
    if (made) return h('div', { class: 'task' }, h('h3', {}, 'Open your election file'), h('p', {}, 'You saved it when you took your first step in this election. Nobody can make it again.'), openFile('Open my election file', 'trustee-state'));
    return h(
      'div',
      { class: 'task' },
      h('h3', {}, 'Make your election file'),
      h('p', {}, 'It holds your secret for this one election. You need it for every step, until the ballots are open.'),
      site.box('warn', 'It cannot be made again', h('p', {}, 'If you lose it, you cannot finish the key or open the ballots. Keep a second copy somewhere else.')),
      newKeyForm(site, 'trustee-new', 'Make and save the file', async (password) => {
        await work.begin();
        return {
          files: [{ name: STATE_FILE, bytes: await work.stateFile(password) }],
          after: () => h(
            'div',
            {},
            h('h3', {}, 'Check that you have it'),
            h('p', {}, 'Open the file you just saved. Nothing goes on the chain before that works.'),
            openFile('Check my copy', 'trustee-saved'),
            door === 'practice' ? h('div', { class: 'practice-panel' }, site.button('Go on without checking it', async () => { work.useUnchecked(); await draw(); })) : null,
          ),
        };
      }),
    );
  };

  // -- the steps -------------------------------------------------------------------------------------------

  const list = (next) => {
    const later = (step) => (step === next.step ? 'now' : 'later');
    const word = { done: 'Done', now: 'Your turn', later: 'Still to come' };
    return h('ol', { class: 'phases' }, Object.entries(STEPS).map(([step, [name]]) => {
      const state = next.mine[step] ? 'done' : later(step);
      const skipped = step === 'groups' && !next.mine.groups && next.meta.ring_seed !== null;
      return h('li', { class: `phase phase-${skipped ? 'done' : state}` }, h('span', { class: 'oval', 'aria-hidden': 'true' }), h('div', {}, h('h3', {}, name, h('span', { class: 'phase-state' }, skipped ? 'Done by others' : word[state]))));
    }));
  };

  const openLine = (next) => {
    const what = work.config.ballotMode === MODE_PAIRWISE ? 'the head-to-head totals, and no single ballot' : `the ${plural(next.meta.ballots, 'ballot')}`;
    const others = work.config.threshold - 1;
    return `Voting is over. This opens your part of ${what}. ${others === 0 ? 'No other trustee is needed.' : `They open only together with ${plural(others, 'other trustee')}.`} This page has checked on the chain that voting is closed.`;
  };

  const turn = (next) => {
    const [name, line, label, working] = STEPS[next.step];
    const progress = h('p', { class: 'hint', role: 'status' });
    return h(
      'div',
      { class: 'task' },
      h('h3', {}, name),
      h('p', {}, next.step === 'open' ? openLine(next) : line),
      site.button(label, async () => {
        const after = await work.act(next.step, async (done, owed) => {
          site.fill(progress, `${done.toLocaleString('en-US')} of ${owed.toLocaleString('en-US')} sent.`);
          await new Promise((resolve) => site.env.setTimeout(resolve, 0));
        });
        if (door === 'practice') await practice.trusteesAct(id);
        site.announce(`Done: ${name}.`);
        shown = '';
        await draw(after.reported ?? null);
      }, { primary: true, working }),
      progress,
    );
  };

  /** Draw what is next for the trustee whose keys are open, or the entrance. */
  async function draw(reported = null) {
    const here = site.stillHere();
    const view = await loadElectionView(site, id);
    if (!here()) return;
    site.fill(controls, practiceControls(site, id, () => draw()));
    if (work === null) {
      if (shown !== `door ${view.status}`) site.fill(body, entrance(view));
      shown = `door ${view.status}`;
      return;
    }
    const mine = work;
    const next = await mine.next();
    if (!here() || work !== mine) return;
    const now = JSON.stringify([next.step, next.mine, next.why, next.owed]);
    if (now === shown) return;
    shown = now;
    const name = mine.config.trustees[mine.index - 1].name || `Trustee ${mine.index}`;
    site.fill(
      body,
      h('p', { class: 'key-open' }, door === 'practice' ? `You are ${name}.` : `The keys of ${name} are open on this screen.`, h('button', { type: 'button', class: 'button small', on: { click: () => { leave(); draw(); } } }, door === 'practice' ? 'Stop being this trustee' : 'Put them away')),
      reported === null ? null : site.box('bad', `The piece from ${mine.config.trustees[reported - 1].name || `trustee ${reported}`} was bad`, h('p', {}, 'Your report is on the chain, and anyone can check it. It ended this election, so a new one has to be created.')),
      h(
        'div',
        { class: 'columns' },
        h('section', {}, h('h2', {}, 'Now'), next.step === 'file' ? fileStep(next.made) : next.step in STEPS ? turn(next) : h('div', { class: 'task' }, h('h3', {}, next.step === 'over' ? 'Nothing left to do' : 'Waiting'), h('p', {}, next.why), next.step === 'over' && next.meta.status === 'tallied' ? site.link('See the result', 'result', id, { class: 'button primary' }) : null)),
        h('section', {}, h('h2', {}, 'Your steps'), list(next)),
      ),
    );
  }

  async function refresh() {
    const here = site.stillHere();
    const look = await glance(site, id);
    // The short summary does not show every step of the others, so with a real key open the steps are looked up every time.
    if (!here() || (look === seen && (work === null || door === 'practice'))) return;
    seen = look;
    await draw();
  }

  const here = site.stillHere();
  site.show(
    place,
    async () => {
      seen = await glance(site, id);
      const view = await loadElectionView(site, id);
      await draw();
      return h('div', {}, h('header', { class: 'page-head' }, h('h1', { tabindex: '-1' }, title), h('p', { class: 'lead' }, `${view.config.title} · ${statusOf(view.status).label}`)), controls, body);
    },
    'Loading the election…',
  ).then((worked) => {
    if (worked && here()) site.poll(refresh);
  });
  return { title, node };
}
