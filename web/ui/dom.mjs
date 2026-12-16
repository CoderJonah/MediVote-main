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

/** A table of strings: `{columns: [...], rows: [[...], ...]}`, the first cell of each row a row header. */
export function textTable(doc, table, caption = '') {
  const node = el(doc, 'table');
  if (caption !== '') node.append(el(doc, 'caption', caption));
  const head = el(doc, 'tr');
  head.append(...table.columns.map((column) => el(doc, 'th', column, { scope: 'col' })));
  const top = el(doc, 'thead');
  top.append(head);
  const body = el(doc, 'tbody');
  body.append(
    ...table.rows.map((row) => {
      const line = el(doc, 'tr');
      line.append(...row.map((cell, k) => (k === 0 ? el(doc, 'th', cell, { scope: 'row' }) : el(doc, 'td', cell))));
      return line;
    }),
  );
  node.append(top, body);
  return node;
}

/**
 * The sections of an explained result (web/js/medivote/tallyview.mjs), as
 * elements: a heading, the paragraphs, the table and the notes of each.
 * Every string goes in as text.
 */
export function renderSections(doc, sections, headingTag = 'h4') {
  const nodes = [];
  for (const section of sections) {
    nodes.push(el(doc, headingTag, section.heading));
    nodes.push(...section.paragraphs.map((text) => el(doc, 'p', text)));
    if (section.table !== null) nodes.push(textTable(doc, section.table, section.heading));
    if (section.notes.length > 0) {
      const notes = el(doc, 'ul');
      notes.append(...section.notes.map((text) => el(doc, 'li', text)));
      nodes.push(notes);
    }
  }
  return nodes;
}
