// SPDX-License-Identifier: Apache-2.0
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const assets = path.join(__dirname, '../assets');
const source = fs.readFileSync(path.join(assets, 'app.js'), 'utf8');
const entry = "  if (document.readyState === 'loading')";
const exposed = source.replace(entry,
  '  globalThis.sessionKeyboardTest = { state, renderSessions, bind };\n' + entry);
assert.notEqual(exposed, source);

class El {
  constructor(attrs = {}) {
    this.attrs = attrs;
    this.listeners = {};
    this.innerHTML = '';
    this.textContent = '';
    this.classList = { add() {}, remove() {}, toggle() {}, contains() { return false; } };
    this.focused = false;
    this.ownerDocument = null;
  }
  addEventListener(name, fn) { this.listeners[name] = fn; }
  setAttribute(name, value) { this.attrs[name] = String(value); }
  getAttribute(name) { return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null; }
  removeAttribute(name) { delete this.attrs[name]; }
  focus() {
    this.focused = true;
    if (this.ownerDocument) this.ownerDocument.activeElement = this;
  }
  closest(selector) {
    if (selector === '[data-session-id]' && this.attrs['data-session-id']) return this;
    return null;
  }
}

function fixture() {
  const nodes = new Map();
  const get = (id) => { if (!nodes.has(id)) nodes.set(id, new El()); return nodes.get(id); };
  const doc = {
    readyState: 'loading',
    getElementById: get,
    addEventListener() {},
    querySelectorAll() { return []; },
    activeElement: null,
  };
  const ctx = { document: doc, fetch() { throw new Error('no network'); }, console };
  vm.runInNewContext(exposed, ctx);
  const api = ctx.sessionKeyboardTest;
  api.state.sessions = [
    { session: { id: 's_one', status: 'completed' } },
    { session: { id: 's_two', status: 'running' } },
    { session: { id: 's_three', status: 'completed' } },
  ];
  api.state.sessionsLoad = 'ready';
  api.state.viewSession = 's_one';
  api.state.lastSessionSig = '';
  api.renderSessions();
  api.state.sessionsTabStopId = 's_one';
  const list = get('sessionsList');
  api.bind();
  const cards = ['s_one', 's_two', 's_three'].map((id) => {
    const card = new El({ 'data-session-id': id });
    card.ownerDocument = doc;
    return card;
  });
  list.querySelectorAll = (selector) => selector === '[data-session-id]' ? cards : [];
  list.querySelector = (selector) => {
    const id = selector.match(/data-session-id="([^"]+)"/)?.[1];
    if (id) return cards.find((card) => card.getAttribute('data-session-id') === id) || null;
    return null;
  };
  return {
    api,
    state: api.state,
    doc,
    list,
    cards,
    cardById: Object.fromEntries(cards.map((card) => [card.getAttribute('data-session-id'), card])),
  };
}

function press(f, card, key) {
  let prevented = false;
  const event = {
    key,
    target: card,
    preventDefault() { prevented = true; },
  };
  f.list.listeners.keydown(event);
  return { prevented };
}

test('session cards use exactly one roving tab stop with selected card preferred', () => {
  const f = fixture();
  const html = f.list.innerHTML;
  const stops = [...html.matchAll(/data-session-id="([^"]+)"[^>]*tabindex="([^"]+)"/g)];
  assert.equal(stops.length, 3);
  assert.deepEqual(stops.map((match) => match[1]), ['s_one', 's_two', 's_three']);
  assert.deepEqual(stops.map((match) => match[2]), ['0', '-1', '-1']);
  assert.equal(f.api.state.sessionsTabStopId, 's_one');
});

test('ArrowDown, ArrowUp, Home and End move focus and tabindex between fictional sessions', () => {
  const f = fixture();
  f.doc.activeElement = f.cardById.s_one;
  let result = press(f, f.cardById.s_one, 'ArrowDown');
  assert.equal(result.prevented, true);
  assert.equal(f.doc.activeElement, f.cardById.s_two);
  assert.equal(f.cardById.s_two.attrs.tabindex, '0');
  assert.equal(f.cardById.s_one.attrs.tabindex, '-1');
  result = press(f, f.cardById.s_two, 'ArrowDown');
  assert.equal(f.doc.activeElement, f.cardById.s_three);
  assert.equal(result.prevented, true);
  press(f, f.cardById.s_three, 'ArrowDown');
  assert.equal(f.doc.activeElement, f.cardById.s_one);
  press(f, f.cardById.s_one, 'ArrowUp');
  assert.equal(f.doc.activeElement, f.cardById.s_three);
  press(f, f.cardById.s_three, 'Home');
  assert.equal(f.doc.activeElement, f.cardById.s_one);
  press(f, f.cardById.s_one, 'End');
  assert.equal(f.doc.activeElement, f.cardById.s_three);
  assert.equal(f.cardById.s_three.attrs.tabindex, '0');
});

test('unhandled keys do not prevent default or change the session tab stop', () => {
  const f = fixture();
  f.doc.activeElement = f.cardById.s_one;
  const result = press(f, f.cardById.s_one, 'Enter');
  assert.equal(result.prevented, false);
  assert.equal(f.api.state.sessionsTabStopId, 's_one');
  assert.equal(f.doc.activeElement, f.cardById.s_one);
});

test('focusin synchronizes roving tabindex without selecting the session', () => {
  const f = fixture();
  f.doc.activeElement = f.cardById.s_three;
  f.list.listeners.focusin({ target: f.cardById.s_three });
  assert.equal(f.api.state.sessionsTabStopId, 's_three');
  assert.equal(f.api.state.viewSession, 's_one');
  assert.equal(f.cardById.s_three.attrs.tabindex, '0');
  assert.equal(f.cardById.s_one.attrs.tabindex, '-1');
  assert.equal(f.cardById.s_two.attrs.tabindex, '-1');
});

test('refresh preserves the focused session card and its tab stop', () => {
  const f = fixture();
  f.api.state.viewSession = 's_two';
  f.api.state.sessionsTabStopId = 's_two';
  f.api.state.lastSessionSig = '';
  f.api.renderSessions();
  f.doc.activeElement = f.cardById.s_two;
  f.api.state.lastSessionSig = '';
  f.api.renderSessions();
  assert.equal(f.doc.activeElement, f.cardById.s_two);
  assert.equal(f.cardById.s_two.focused, true);
  assert.equal(f.cardById.s_two.attrs.tabindex, '0');
  assert.equal(f.cardById.s_one.attrs.tabindex, '-1');
  assert.equal(f.cardById.s_three.attrs.tabindex, '-1');
});

test('refresh selects the first surviving card as the one tab stop if the old one is gone', () => {
  const f = fixture();
  f.api.state.sessions = [
    { session: { id: 's_two', status: 'running' } },
    { session: { id: 's_three', status: 'completed' } },
  ];
  f.api.state.viewSession = 's_two';
  f.api.state.sessionsTabStopId = 's_one';
  f.api.state.lastSessionSig = '';
  f.api.renderSessions();
  assert.equal(f.api.state.sessionsTabStopId, 's_two');
  const html = f.list.innerHTML;
  const stops = [...html.matchAll(/data-session-id="([^"]+)"[^>]*tabindex="([^"]+)"/g)];
  assert.deepEqual(stops.map((match) => match[2]), ['0', '-1']);
});

test('empty ledger does not leave a stale session tab stop in the UI', () => {
  const f = fixture();
  f.api.state.sessions = [];
  f.api.state.sessionsTabStopId = 's_one';
  f.api.state.lastSessionSig = '';
  f.api.renderSessions();
  assert.equal(f.api.state.sessionsTabStopId, 's_one');
  assert.match(f.list.innerHTML, /No sessions in this ledger yet/);
  assert.match(f.list.innerHTML, /does not start an agent/);
});
