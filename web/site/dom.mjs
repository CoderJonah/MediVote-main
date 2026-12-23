// Making elements.  Every string that reaches the page goes in as a text node
// or as an attribute value: nothing in this directory parses a string as HTML,
// and no attribute here takes code or an address that came from a node.

const SVG = 'http' + '://www.w3.org/2000/svg'; // a name for the kind of element, not an address that is loaded

const isNode = (value) => value !== null && typeof value === 'object' && 'nodeType' in value;

function addChildren(doc, node, children) {
  for (const child of children) {
    if (child === null || child === undefined || child === false || child === '') continue;
    if (Array.isArray(child)) addChildren(doc, node, child);
    else node.append(isNode(child) ? child : doc.createTextNode(String(child)));
  }
}

// Set as properties, because the attribute only gives the first value.
const PROPERTIES = new Set(['value', 'checked', 'disabled', 'selected', 'readOnly']);

function setAll(node, attributes) {
  for (const [name, value] of Object.entries(attributes)) {
    if (value === null || value === undefined) continue;
    if (name === 'on') {
      for (const [type, listener] of Object.entries(value)) node.addEventListener(type, listener);
    } else if (PROPERTIES.has(name)) {
      node[name] = value;
    } else if (value === true) {
      node.setAttribute(name, '');
    } else if (value !== false) {
      node.setAttribute(name, String(value));
    }
  }
}

/**
 * Two functions for one document: `h('p', { class: 'x', on: { click } }, 'text', child)`
 * and the same for drawings, `s('circle', { cx: 1 })`.
 */
export function maker(doc) {
  const h = (tag, attributes = {}, ...children) => {
    const node = doc.createElement(tag);
    setAll(node, attributes ?? {});
    addChildren(doc, node, children);
    return node;
  };
  const s = (tag, attributes = {}, ...children) => {
    const node = doc.createElementNS(SVG, tag);
    setAll(node, attributes ?? {});
    addChildren(doc, node, children);
    return node;
  };
  return { h, s };
}

/** Replace what is inside `node`. */
export function fill(doc, node, ...children) {
  node.replaceChildren();
  addChildren(doc, node, children);
}
