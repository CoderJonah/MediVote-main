// The website: which screen is showing, and the frame around it.
//
//     startSite(document, environment)   // environment: browserEnvironment(document) unless given
//
// The address after `#` names the screen (site/core.mjs, `parseRoute`).  A
// screen is a function `(site, id) => ({title, node})`; it is made afresh
// each time it is shown, and `site.endVisit()` clears up after the last one.

import { Site, parseRoute, routeTo } from './site/core.mjs';
import { mark } from './site/pictures.mjs';
import * as learn from './site/views_learn.mjs';
import * as organizers from './site/views_organize.mjs';
import * as read from './site/views_read.mjs';
import * as trustees from './site/views_trustee.mjs';
import * as voters from './site/views_vote.mjs';

const NAME = 'MediVote';

/** Every screen by the name in its address; the ones in NEEDS_ID are about one election. */
export const SCREENS = Object.freeze({
  home: read.home,
  elections: read.elections,
  election: read.election,
  result: read.result,
  record: read.record,
  vote: voters.vote,
  register: voters.register,
  check: voters.check,
  organize: organizers.organize,
  'organize-new': organizers.organizeNew,
  manage: organizers.manage,
  trustee: trustees.trustee,
  keys: organizers.keys,
  how: learn.how,
  safety: learn.safety,
  network: learn.network,
  about: learn.about,
  device: learn.device,
});
export const NEEDS_ID = Object.freeze(['election', 'result', 'record', 'vote', 'register', 'manage', 'trustee']);

const MENU = [['Elections', 'elections'], ['Check a ballot', 'check'], ['How it works', 'how'], ['Organize', 'organize']];
const FOOT = [['How it works', 'how'], ['What it cannot do', 'safety'], ['The network', 'network'], ['Test this device', 'device'], ['Who runs this site', 'about']];

/** What the site needs from a real browser. */
export function browserEnvironment(doc) {
  const view = doc.defaultView;
  return {
    platform: view,
    origin: view.location.origin,
    fetch: (...request) => view.fetch(...request),
    setTimeout: (task, ms) => view.setTimeout(task, ms),
    clearTimeout: (timer) => view.clearTimeout(timer),
    readFile: async (file) => new Uint8Array(await file.arrayBuffer()),
    async download(name, bytes) {
      const url = view.URL.createObjectURL(new view.Blob([bytes], { type: 'application/json' }));
      const link = doc.createElement('a');
      link.href = url;
      link.download = name;
      doc.body.append(link);
      link.click();
      link.remove();
      view.setTimeout(() => view.URL.revokeObjectURL(url), 10000);
      return true;
    },
    async copy(text) {
      if (!view.navigator.clipboard) return false;
      await view.navigator.clipboard.writeText(text);
      return true;
    },
    hash: () => view.location.hash,
    go(hash) {
      if (view.location.hash === hash) view.dispatchEvent(new view.Event('hashchange'));
      else view.location.hash = hash;
    },
    onHash: (listener) => view.addEventListener('hashchange', listener),
    scrollTop: () => view.scrollTo(0, 0),
  };
}

/** Put the site into `doc` and show the screen its address names.  Resolves to the `Site` once that is done. */
export async function startSite(doc, environment = browserEnvironment(doc)) {
  const site = new Site(doc, environment);
  const { h } = site;
  const $ = (id) => doc.getElementById(id);
  const main = $('main');
  const menu = $('menu');
  const menuButton = $('menu-button');
  let current = { name: 'home', id: null };

  const openMenu = (open) => {
    menuButton.setAttribute('aria-expanded', String(open));
    menu.classList.toggle('menu-open', open);
  };
  menuButton.addEventListener('click', () => openMenu(menuButton.getAttribute('aria-expanded') !== 'true'));
  doc.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && menuButton.getAttribute('aria-expanded') === 'true') {
      openMenu(false);
      menuButton.focus();
    }
  });
  $('skip').addEventListener('click', (event) => {
    event.preventDefault(); // `#main` is not the name of a screen
    main.focus();
  });
  site.fill($('brand'), mark(site), h('span', {}, NAME));

  function drawFrame() {
    site.fill(
      $('strip'),
      site.isPractice
        ? h('div', { class: 'wrap' }, h('p', {}, h('b', {}, 'Practice.'), ' Made-up voters. Nothing counts, and nothing leaves this page.'), h('button', { type: 'button', class: 'strip-button', on: { click: async () => { await site.leavePractice(); site.go('home'); } } }, 'Leave'))
        : site.silent
          ? h('div', { class: 'wrap' }, h('p', {}, h('b', {}, 'The node is not answering.'), ' What you see may be old.'))
          : h('div', { class: 'wrap' }, h('p', {}, h('b', {}, environment.notice?.[0] ?? 'Test software.'), ` ${environment.notice?.[1] ?? 'Not for real elections yet.'} `, site.link('See the limits', 'safety'))),
    );
    $('strip').classList.toggle('strip-practice', site.isPractice);
    const here = (name) => (name === current.name || (name === 'elections' && ['election', 'vote', 'register', 'result', 'record'].includes(current.name)) || (name === 'organize' && ['organize-new', 'manage', 'trustee', 'keys'].includes(current.name)) ? 'page' : null);
    site.fill(menu, h('ul', {}, MENU.map(([label, name]) => h('li', {}, site.link(label, name, null, { 'aria-current': here(name) })))));
    site.fill(
      $('foot'),
      h('ul', {}, FOOT.map(([label, name]) => h('li', {}, site.link(label, name)))),
      h('p', {}, site.network === null ? 'No election network is connected.' : site.isPractice ? 'Connected to the practice chain inside this page.' : `Connected to ${site.network.name}.`),
    );
  }

  site.drawFrame = drawFrame;

  function show(moveFocus) {
    current = parseRoute(environment.hash());
    site.endVisit();
    openMenu(false);
    const known = Object.hasOwn(SCREENS, current.name) && NEEDS_ID.includes(current.name) === (current.id !== null);
    const { title, node } = known ? SCREENS[current.name](site, current.id) : learn.notFound(site);
    doc.title = current.name === 'home' ? `${NAME}: ranked voting you can check` : `${title} · ${NAME}`;
    drawFrame();
    site.fill(main, node);
    if (moveFocus) {
      environment.scrollTop();
      (main.querySelector('h1') ?? main).focus({ preventScroll: true });
    }
  }

  await site.loadConfig();
  await site.connectConfigured();
  show(false);
  site.listeners.add(() => show(true));
  environment.onHash(() => show(true));
  return site;
}

export { routeTo };
