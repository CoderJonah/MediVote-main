// A stand-in for the document: only what app.mjs and ui/dom.mjs call.  Not a
// test itself; shared by ui.test.mjs and by the scripted voter that drives
// app.mjs against a real node (live_voter.mjs).

import assert from 'node:assert/strict';

export class FakeElement {
  constructor(tagName, doc) {
    Object.assign(this, { tagName, doc, children: [], attributes: {}, listeners: {}, ownText: '', value: '', checked: false, disabled: false, files: [] });
  }
  set textContent(value) {
    this.children = [];
    this.ownText = String(value);
  }
  get textContent() {
    return [this.ownText, ...this.children.map((child) => child.textContent)].filter(Boolean).join(' ');
  }
  setAttribute(name, value) {
    this.attributes[name] = String(value);
  }
  // A real element would parse these as markup.  The page must never use them:
  // without these traps an assignment would quietly make a plain property here
  // and a test would see nothing.
  set innerHTML(value) {
    assert.fail('the page never parses a string as HTML (innerHTML)');
  }
  set outerHTML(value) {
    assert.fail('the page never parses a string as HTML (outerHTML)');
  }
  insertAdjacentHTML() {
    assert.fail('the page never parses a string as HTML (insertAdjacentHTML)');
  }
  append(...nodes) {
    for (const node of nodes) assert.ok(node instanceof FakeElement, 'only elements are appended, never strings');
    this.children.push(...nodes);
  }
  replaceChildren(...nodes) {
    this.ownText = '';
    this.children = [];
    this.append(...nodes);
  }
  addEventListener(type, listener) {
    (this.listeners[type] ??= []).push(listener);
  }
  async fire(type, { evenIfDisabled = false } = {}) {
    assert.ok(evenIfDisabled || !this.disabled, `${this.attributes.id} is disabled`);
    for (const listener of this.listeners[type] ?? []) await listener({ target: this });
  }
  focus() {
    this.doc.activeElement = this;
  }
  click() {}
  remove() {}
  find(id) {
    if (this.attributes.id === id) return this;
    for (const child of this.children) {
      const found = child.find(id);
      if (found) return found;
    }
    return null;
  }
}

export class FakeDocument {
  constructor(html) {
    this.fixed = new Map();
    for (const [, tag, id] of html.matchAll(/<([a-z0-9]+)\b[^>]*?\sid="([^"]+)"/g)) {
      const node = new FakeElement(tag, this);
      node.attributes.id = id;
      this.fixed.set(id, node);
    }
    this.body = new FakeElement('body', this);
    this.made = [];
    this.activeElement = null;
  }
  createElement(tag) {
    const node = new FakeElement(tag, this);
    this.made.push(node);
    return node;
  }
  write() {
    assert.fail('the page never writes markup into the document (document.write)');
  }
  /** Every element there is: the ones of index.html, and every one the page ever made (shown now or not). */
  everyElement() {
    return [...this.fixed.values(), this.body, ...this.made];
  }
  getElementById(id) {
    if (this.fixed.has(id)) return this.fixed.get(id);
    for (const node of this.fixed.values()) {
      const found = node.find(id);
      if (found) return found;
    }
    return null;
  }
}
