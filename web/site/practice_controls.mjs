// The buttons that exist only in practice: they do what other people, or the
// clock, would do in a real election.

import { plural } from './words.mjs';

/** The panel for one election, or `null` outside practice and when there is nothing to do. */
export function practiceControls(site, id, refresh) {
  if (!site.isPractice) return null;
  const { h, practice } = site;
  const status = practice.statusOf(id);
  const can = practice.trusteesCan(id);
  const act = (label, line, action, working) => h('div', { class: 'practice-act' }, h('p', {}, line), site.button(label, async () => { await action(); await refresh(); }, { working }));
  const acts = [];
  if (can === 'key') acts.push(act('Let the trustees finish the key', `${plural(practice.practiceTrustees(id).filter(({ taken }) => !taken).length, 'pretend trustee')} will do what they can of making the election key.`, () => practice.trusteesAct(id), 'Making the key…'));
  if (can === 'groups') acts.push(act('Let the trustees sort the voters', 'The voter list is closed, so the pretend trustees can sort the voters into groups.', () => practice.trusteesAct(id), 'Sorting…'));
  if (status === 'ready') acts.push(act('Skip to the opening time', 'The practice clock jumps ahead. Other practice elections see the same clock.', () => practice.skipToOpening(id), 'Opening…'));
  if (status === 'open') {
    const spare = practice.sparesFor(id) - 1;
    if (spare > 0) {
      acts.push(
        act('Let pretend voters vote', `Up to ${plural(Math.min(spare, 5), 'pretend voter')} will cast made-up ballots.`, async () => {
          for (let i = 0; i < 5; i++) {
            if (!(await practice.pretendBallot(id))) break;
            await new Promise((resolve) => site.env.setTimeout(resolve, 0));
          }
        }, 'Voting…'),
      );
    }
    acts.push(act('Close voting now', 'A real election closes at its time and cannot be closed by hand.', () => practice.closeNow(id), 'Closing…'));
  }
  if (can === 'count') acts.push(act('Let the trustees open the ballots', 'The pretend trustees open the ballots, and the practice chain counts them.', () => practice.trusteesAct(id), 'Counting…'));
  if (acts.length === 0) return null;
  return h('section', { class: 'practice-panel', 'aria-label': 'Practice controls' }, h('h2', {}, 'Practice controls'), acts);
}

