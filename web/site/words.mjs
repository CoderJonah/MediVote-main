// The words the site uses for what the chain says, in one place.  Every
// sentence here states what the code does (docs/STATUS.md, docs/TALLY_RULES.md);
// change the code and the sentence together.

export const STATUS = Object.freeze({
  setup: { label: 'Being set up', line: 'The key is being made and voters are being added.' },
  ready: { label: 'Opens later', line: 'Everything is in place. Voting has not started.' },
  open: { label: 'Open', line: 'Ballots are being accepted.' },
  closed: { label: 'Counting', line: 'Voting is over. The trustees are opening the ballots.' },
  tallied: { label: 'Counted', line: 'The result is on the chain.' },
  failed: { label: 'Called off', line: 'This election stopped before it had a result.' },
});

export const statusOf = (status) => STATUS[status] ?? { label: 'Unknown', line: 'The node reports a status this page does not know.' };

export const FAILURES = Object.freeze({
  not_ready: 'The key or the voter list was not finished when voting was due to open.',
  ceremony_deadline: 'The trustees did not finish making the election key in time.',
  ring_seed_deadline: 'The trustees did not sort the voters into groups in time.',
  dkg_complaint: 'A trustee reported a problem while the election key was being made. Any such report ends the election.',
  decryption_deadline: 'Too few trustees opened the ballots in time, so there is no result.',
  tally_failed: 'The opened ballots could not be counted.',
  internal_error: 'The nodes met an error in this election and stopped it.',
});

export const RULES = Object.freeze({
  condorcet_irv: {
    name: 'Head to head, then instant runoff',
    line: 'Elects the choice that beats every other one to one. If there is none, an instant runoff decides.',
  },
  irv: {
    name: 'Instant runoff',
    line: 'The choice with the fewest votes drops out, round by round, until one has more than half of the ballots still counting. This is what laws usually mean by ranked choice voting.',
  },
  ranked_pairs: { name: 'Ranked pairs', line: 'Takes the head-to-head wins from strongest to weakest and keeps each one that does not contradict the ones before it.' },
  schulze: { name: 'Schulze method', line: 'Compares choices by the strongest chain of head-to-head wins that leads from one to the other.' },
  minimax: { name: 'Minimax', line: 'Elects the choice whose worst head-to-head defeat is the smallest. In rare cases that choice loses every comparison.' },
  copeland: { name: 'Copeland', line: 'Counts head-to-head wins minus losses. Ties are common, and a seed fixed by the ballots breaks them.' },
  borda: { name: 'Borda count', line: 'Gives points for each place on the ballot. It can pass over a choice that most voters put first.' },
});
export const ruleOf = (rule) => RULES[rule] ?? { name: String(rule).slice(0, 32), line: '' };

export const MODES = Object.freeze({
  encrypted_ranking: {
    name: 'Rankings published without names',
    line: 'After voting closes, every ranking is opened and shown without a name. Anyone can count them again. Works with every counting rule.',
  },
  pairwise: {
    name: 'Only totals opened',
    line: 'The trustees open only the head-to-head totals. Voters must rank every choice, there can be at most ten, and rules that need the full rankings are not available.',
  },
});
export const modeOf = (mode) => MODES[mode] ?? { name: String(mode), line: '' };

/** The limits a voter or an organizer has to know, most serious first (docs/STATUS.md). */
export const LIMITS = Object.freeze([
  ['It has had no outside review.', 'The people who wrote the software also wrote its tests. Nobody independent has audited it, so it must not be used for a real election yet.'],
  ['You can prove how you voted.', 'Someone who has your key can find your ballot. So can someone who has your receipt, once an election that publishes rankings is counted. That makes it possible to buy a vote or to force one.'],
  ['The registrar decides who is on the voter list.', 'The software proves that a ballot came from a key on the list. It cannot tell whose key it is, or whether someone was left out.'],
  ['Enough trustees together can read every ballot.', 'Each election says how many it takes. They could do it before voting closes, and nobody would see it. They still cannot tell which voter in a group cast a ballot.'],
  ['One trustee can stop an election.', 'A trustee who reports a problem or stays silent while the key is made ends the election, and it has to be created again.'],
  ['Your group can be small.', 'Your ballot is hidden among the voters in your group, which can be as few as two people.'],
  ['Your device and this page see your vote.', 'A virus, a browser extension or whoever controls this website could change or copy your vote. This page cannot detect that.'],
  ['The node sees your network address.', 'It can tell which address a ballot came from, though not what is on the ballot.'],
]);

const HEX = /^[0-9a-f]+$/;
/** The two ends of a long hex name; the whole of it is always one press away. */
export const shortHex = (hex, ends = 6) => (typeof hex === 'string' && HEX.test(hex) && hex.length > ends * 2 + 3 ? `${hex.slice(0, ends)}…${hex.slice(-ends)}` : String(hex));

export const plural = (count, one, many = `${one}s`) => `${count.toLocaleString('en-US')} ${count === 1 ? one : many}`;

/** "A", "A and B", "A, B and C". */
export function listed(items) {
  if (items.length < 2) return items.join('');
  return `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`;
}

/** Milliseconds since 1970 in the reader's own time zone, which is named. */
export function when(ms) {
  if (!Number.isSafeInteger(ms) || ms < 0 || ms > 8.64e15) return 'an unknown time';
  return new Intl.DateTimeFormat('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit', timeZoneName: 'short' }).format(new Date(ms));
}

/** "in 3 hours", "2 days ago", from `now`. */
export function fromNow(ms, now) {
  const difference = ms - now;
  const size = Math.abs(difference);
  const units = [['year', 31557600000], ['month', 2629800000], ['day', 86400000], ['hour', 3600000], ['minute', 60000]];
  const [unit, length] = units.find(([, one]) => size >= one) ?? ['minute', 60000];
  if (size < 60000) return difference >= 0 ? 'in less than a minute' : 'just now';
  const count = Math.floor(size / length);
  return difference >= 0 ? `in ${plural(count, unit)}` : `${plural(count, unit)} ago`;
}
