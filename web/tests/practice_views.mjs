// Every view the practice node (web/site/practice.mjs) gives of the recorded
// chain, as one JSON object on standard output: tests/unit/test_site.py
// compares them with what medivote/election/queries.py says of the same state.
import { readFileSync } from 'node:fs';
import { PracticeNode } from '../site/practice.mjs';

const node = await PracticeNode.create(JSON.parse(readFileSync(new URL('../practice/chain.json', import.meta.url), 'utf8')));
const ask = async (path) => {
  const answer = await node.fetch(node.origin + path);
  return { status: answer.status, body: JSON.parse(await answer.text()) };
};
const out = { elections: await ask('/v1/elections'), status: await ask('/v1/status'), views: {} };
for (const id of node.slugs.values()) {
  const base = `/v1/elections/${id}`;
  const views = {};
  for (const [name, path] of Object.entries({
    election: '', ceremony: '/ceremony', roll: '/roll', ballots: '/ballots?start=0&limit=100', ballots_page: '/ballots?start=1&limit=2', decryption: '/decryption?start=0&limit=100',
    positions: '/positions?first=0&limit=100', positions_page: '/positions?first=1&limit=2', result: '/result', explanation: '/explanation',
  })) views[name] = await ask(base + path);
  views.rings = [];
  for (let index = 0; index < (views.election.body.data.ring_sizes ?? []).length; index++) views.rings.push(await ask(`${base}/rings/${index}`));
  out.views[id] = views;
}
process.stdout.write(JSON.stringify(out));
