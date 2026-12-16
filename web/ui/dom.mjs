// The few DOM helpers the page uses.  Text from the network (candidate names,
// titles, error messages, everything) only ever goes through `textContent`
// here: nothing in this directory parses a string as HTML.

/** A new element with text content and plain attributes. */
export function el(doc, tag, text = '', attributes = {}) {
  const node = doc.createElement(tag);
  if (text !== '') node.textContent = text;
  for (const [name, value] of Object.entries(attributes)) node.setAttribute(name, String(value));
  return node;
}

/** Replace everything inside `node` with the given nodes. */
export function fill(node, ...children) {
  node.replaceChildren(...children);
}

/** Show one line of text in `node`. */
export function say(node, text) {
  node.textContent = text;
}

const WORDS = new Map([
  [true, ['Verified:', 'check-verified']],
  [false, ['FAILED:', 'check-failed']],
  [null, ['Not verified:', 'check-unverified']],
]);

/** Fill a list with checks; each line starts with its state as a word. */
export function renderChecks(doc, list, checks) {
  fill(
    list,
    ...checks.map((item) => {
      const [word, className] = WORDS.get(item.ok === true ? true : item.ok === false ? false : null);
      const line = el(doc, 'li', '', { class: className });
      line.append(el(doc, 'span', word, { class: 'check-word' }), el(doc, 'span', item.detail ? `${item.what} (${item.detail})` : item.what));
      return line;
    }),
  );
}

/** A definition list of `[term, value]` pairs. */
export function facts(doc, pairs) {
  const list = el(doc, 'dl', '', { class: 'facts' });
  for (const [term, value] of pairs) list.append(el(doc, 'dt', term), el(doc, 'dd', String(value)));
  return list;
}
