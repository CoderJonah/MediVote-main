// A small document for the tests of the website: a tree with text nodes,
// attributes, a few properties, events and simple selectors.  It is not a
// browser (no layout, no styles, no real focus rules), and it is stricter
// than one: every way of turning a string into markup fails the test.
//
// Not a test itself; shared by site.test.mjs and live_site.mjs.

import assert from 'node:assert/strict';

const VOID = new Set(['meta', 'link', 'input', 'br', 'hr', 'img']);
const ENTITIES = { '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"' };

class PageNode {
  constructor(doc, type) {
    this.ownerDocument = doc;
    this.nodeType = type;
    this.parentNode = null;
  }
  get isConnected() {
    let node = this;
    while (node.parentNode) node = node.parentNode;
    return node === this.ownerDocument.documentElement;
  }
  remove() {
    if (this.parentNode) this.parentNode.childNodes = this.parentNode.childNodes.filter((node) => node !== this);
    this.parentNode = null;
    this.ownerDocument.dropLostFocus();
  }
}

class PageText extends PageNode {
  constructor(doc, text) {
    super(doc, 3);
    this.data = String(text);
  }
  get textContent() {
    return this.data;
  }
}

export class PageElement extends PageNode {
  constructor(doc, tag) {
    super(doc, 1);
    this.tagName = tag.toUpperCase();
    this.childNodes = [];
    this.attributes = new Map();
    this.listeners = new Map();
    this.files = [];
    this.own = {};
    const names = () => (this.getAttribute('class') ?? '').split(/\s+/).filter(Boolean);
    this.classList = {
      contains: (name) => names().includes(name),
      toggle: (name, on = !names().includes(name)) => {
        this.setAttribute('class', [...names().filter((item) => item !== name), ...(on ? [name] : [])].join(' '));
        return on;
      },
    };
  }

  // -- the tree
  append(...nodes) {
    for (const node of nodes) {
      assert.ok(node instanceof PageNode, 'only nodes are appended, never strings');
      node.remove();
      node.parentNode = this;
      this.childNodes.push(node);
    }
  }
  replaceChildren(...nodes) {
    for (const node of this.childNodes) node.parentNode = null;
    this.childNodes = [];
    this.ownerDocument.dropLostFocus();
    this.append(...nodes);
  }
  contains(node) {
    for (let at = node; at; at = at.parentNode) if (at === this) return true;
    return false;
  }
  get children() {
    return this.childNodes.filter((node) => node.nodeType === 1);
  }
  get lastElementChild() {
    return this.children.at(-1) ?? null;
  }
  get textContent() {
    return this.childNodes.map((node) => node.textContent).join('');
  }
  set textContent(value) {
    this.replaceChildren(...(String(value) === '' ? [] : [new PageText(this.ownerDocument, value)]));
  }
  *all() {
    for (const child of this.children) {
      yield child;
      yield* child.all();
    }
  }
  matches(selector) {
    const { groups } = /^(?<tag>[a-z][a-z0-9]*)?(?:#(?<id>[\w-]+))?(?:\.(?<name>[\w-]+))?(?:\[(?<attribute>[\w-]+)(?:="(?<value>[^"]*)")?\])?$/.exec(selector) ?? assert.fail(`selector ${selector}`);
    return (
      (!groups.tag || this.tagName === groups.tag.toUpperCase()) && (!groups.id || this.getAttribute('id') === groups.id) && (!groups.name || this.classList.contains(groups.name)) &&
      (!groups.attribute || (this.hasAttribute(groups.attribute) && (groups.value === undefined || this.getAttribute(groups.attribute) === groups.value)))
    );
  }
  querySelectorAll(selector) {
    const steps = selector.trim().split(/\s+/);
    return [...this.all()].filter((node) => {
      if (!node.matches(steps.at(-1))) return false;
      let at = node.parentNode;
      for (const step of steps.slice(0, -1).reverse()) {
        while (at && !at.matches(step)) at = at.parentNode;
        if (!at) return false;
        at = at.parentNode;
      }
      return true;
    });
  }
  querySelector(selector) {
    return this.querySelectorAll(selector)[0] ?? null;
  }

  // -- attributes and properties
  setAttribute(name, value) {
    assert.ok(!/^on/i.test(name) && name !== 'style', `no code or style in an attribute (${name})`);
    this.attributes.set(name, String(value));
  }
  getAttribute(name) {
    return this.attributes.get(name) ?? null;
  }
  hasAttribute(name) {
    return this.attributes.has(name);
  }
  get hidden() {
    return this.hasAttribute('hidden');
  }
  set hidden(value) {
    if (value) this.attributes.set('hidden', '');
    else this.attributes.delete('hidden');
  }
  get id() {
    return this.getAttribute('id') ?? '';
  }
  get value() {
    if (this.tagName === 'SELECT' && this.own.value === undefined) return this.children[0]?.getAttribute('value') ?? '';
    return this.own.value ?? this.getAttribute('value') ?? '';
  }
  set value(value) {
    this.own.value = this.tagName === 'SELECT' ? (this.children.some((option) => option.getAttribute('value') === String(value) || option.own.value === String(value)) ? String(value) : '') : String(value);
  }
  get checked() {
    return this.own.checked === true;
  }
  set checked(value) {
    this.own.checked = Boolean(value);
  }
  get disabled() {
    return this.own.disabled ?? this.hasAttribute('disabled');
  }
  set disabled(value) {
    this.own.disabled = Boolean(value);
    if (value && this.ownerDocument.activeElement === this) this.ownerDocument.activeElement = this.ownerDocument.body; // as Chrome does
  }

  // -- events
  addEventListener(type, listener) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener]);
  }
  /** Every listener's promise, so that a test can wait for what a press started. */
  fire(type, more = {}) {
    const event = { type, target: this, preventDefault() {}, ...more };
    return Promise.all((this.listeners.get(type) ?? []).map((listener) => listener(event)));
  }
  async click() {
    assert.ok(!this.disabled, `"${this.textContent}" is disabled`);
    assert.ok(this.isConnected, `"${this.textContent}" is on the page`);
    const type = this.getAttribute('type');
    if (type === 'radio' && !this.checked) {
      for (const other of this.ownerDocument.querySelectorAll('input')) if (other.getAttribute('type') === 'radio' && other.getAttribute('name') === this.getAttribute('name')) other.checked = false;
      this.checked = true;
      await this.fire('change');
    } else if (type === 'checkbox') {
      this.checked = !this.checked;
      await this.fire('change');
    }
    await this.fire('click');
  }
  focus() {
    if (this.isConnected && !this.disabled) this.ownerDocument.activeElement = this;
  }
  scrollIntoView() {}
}
for (const name of ['innerHTML', 'outerHTML']) {
  Object.defineProperty(PageElement.prototype, name, { set: () => assert.fail(`the site never parses a string as HTML (${name})`) });
}
PageElement.prototype.insertAdjacentHTML = () => assert.fail('the site never parses a string as HTML (insertAdjacentHTML)');

export class PageDocument {
  /** From the text of index.html: enough of a parser for that file and nothing else. */
  constructor(html) {
    this.listeners = new Map();
    this.hidden = false;
    this.title = '';
    let at = null;
    const source = html.replace(/<!doctype[^>]*>/i, '').replace(/<!--[\s\S]*?-->/g, '');
    for (const [piece, close, tag, attributes] of source.matchAll(/<(\/?)([a-z][a-z0-9]*)([^>]*)>|[^<]+/g)) {
      if (!tag) {
        if (at && piece.trim() !== '') at.append(new PageText(this, piece.replace(/&\w+;/g, (entity) => ENTITIES[entity] ?? assert.fail(entity))));
      } else if (close) {
        assert.equal(at.tagName, tag.toUpperCase(), 'index.html closes its elements in order');
        at = at.parentNode ?? at;
      } else {
        const node = new PageElement(this, tag);
        for (const [, name, , value] of attributes.matchAll(/([\w-]+)(="([^"]*)")?/g)) node.setAttribute(name, value ?? '');
        if (at) at.append(node);
        else this.documentElement = node;
        if (!VOID.has(tag)) at = node;
      }
    }
    this.body = this.querySelector('body');
    this.activeElement = this.body;
    this.title = this.querySelector('title').textContent;
  }
  createElement(tag) {
    return new PageElement(this, tag);
  }
  createElementNS(space, tag) {
    assert.equal(space, 'http://www.w3.org/2000/svg');
    return new PageElement(this, tag);
  }
  createTextNode(text) {
    return new PageText(this, text);
  }
  getElementById(id) {
    return [...this.documentElement.all()].find((node) => node.getAttribute('id') === id) ?? null;
  }
  querySelector(selector) {
    return this.documentElement.querySelector(selector);
  }
  querySelectorAll(selector) {
    return this.documentElement.querySelectorAll(selector);
  }
  addEventListener(type, listener) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener]);
  }
  dropLostFocus() {
    if (this.activeElement && !this.activeElement.isConnected) this.activeElement = this.body;
  }
  write() {
    assert.fail('the site never writes markup into the document');
  }
}

/** A reader of the site: opens an address, presses what they can see, types, and reads. */
export class Reader {
  constructor(doc, environment) {
    this.doc = doc;
    this.saved = [];
    this.address = '';
    this.moved = [];
    this.environment = {
      platform: globalThis,
      // Waiting is shortened, never skipped.  A watch that would go on for ever does not keep the tests running.
      setTimeout: (task, ms) => (ms < 10000 ? setTimeout(task, Math.min(ms, 20)) : setTimeout(task, 20).unref()),
      clearTimeout: (timer) => clearTimeout(timer),
      readFile: async (file) => file.bytes,
      download: async (name, bytes) => (this.saved.push({ name, bytes }), true),
      copy: async (text) => ((this.copied = text), true),
      hash: () => this.address,
      go: (hash) => {
        this.address = hash;
        setTimeout(() => this.moved.forEach((listener) => listener()), 0);
      },
      onHash: (listener) => this.moved.push(listener),
      scrollTop() {},
      ...environment,
    };
  }
  $(id) {
    return this.doc.getElementById(id) ?? assert.fail(`no element #${id}`);
  }
  get main() {
    return this.$('main');
  }
  get text() {
    return this.main.textContent;
  }
  async until(test, what, ms = 30000) {
    const end = Date.now() + ms;
    for (;;) {
      const value = test();
      if (value) return value;
      if (Date.now() > end) assert.fail(`still waiting for ${what}; the page says: ${this.text.slice(0, 1500)}`);
      await new Promise((resolve) => setTimeout(resolve, 5));
    }
  }
  /** Until nothing on the page says that it is waiting. */
  settled() {
    return this.until(() => this.doc.querySelectorAll('.waiting').length === 0, 'the page to settle');
  }
  async open(name, id = null) {
    this.address = id === null ? `#${name}` : `#${name}-${id}`;
    for (const listener of this.moved) listener();
    await this.settled();
  }
  buttons(label) {
    const says = (node) => (label instanceof RegExp ? label.test(node.getAttribute('aria-label') ?? node.textContent) : (node.getAttribute('aria-label') ?? node.textContent) === label);
    return this.doc.querySelectorAll('button').filter(says);
  }
  async press(label) {
    const found = this.buttons(label);
    assert.equal(found.length, 1, `one button "${label}"; the page says: ${this.text.slice(0, 1500)}`);
    await found[0].click();
    await new Promise((resolve) => setTimeout(resolve, 1));
    await this.settled();
  }
  async type(id, value) {
    this.$(id).value = value;
    await this.$(id).fire('input');
    await this.$(id).fire('change');
  }
  choose(id, bytes) {
    this.$(id).files = [{ bytes }];
  }
  sees(pattern) {
    assert.match(this.text, pattern);
  }
}
