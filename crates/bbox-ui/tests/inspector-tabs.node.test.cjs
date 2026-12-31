// SPDX-License-Identifier: Apache-2.0
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const assets = path.join(__dirname, '../assets');
const source = fs.readFileSync(path.join(assets, 'app.js'), 'utf8');
const html = fs.readFileSync(path.join(assets, 'index.html'), 'utf8');
const entry = "  if (document.readyState === 'loading')";
assert.ok(source.includes(entry));
const exposed = source.replace(entry, "  globalThis.tabTest = { state, setTab, bind };\n" + entry);
assert.notEqual(exposed, source);

function attrsOf(tag) {
  const attrs = {};
  for (const match of tag.matchAll(/([:\w-]+)="([^"]*)"/g)) attrs[match[1]] = match[2];
  return attrs;
}
const tabTags = [...html.matchAll(/<button\b[^>]*\bdata-tab=\"[^\"]*\"[^>]*>/g)].map(match => attrsOf(match[0]));
assert.equal(tabTags.length, 4);
assert.deepEqual(tabTags.map(attrs => attrs['data-tab']), ['timeline', 'approvals', 'diff', 'sessions']);

class Element {
  constructor(attrs = {}) {
    this.attrs = { ...attrs }; this.id = attrs.id; this.listeners = {}; this.textContent = ''; this.innerHTML = '';
    this.value = ''; this.disabled = false; this.focused = false; this.open = false; this.style = {};
    const classes = new Set();
    this.classList = { add: x => classes.add(x), remove: x => classes.delete(x),
      toggle: (x, force) => force === undefined ? (classes.has(x) ? classes.delete(x) : classes.add(x)) : (force ? classes.add(x) : classes.delete(x)),
      contains: x => classes.has(x) };
  }
  addEventListener(name, fn) { (this.listeners[name] ||= []).push(fn); }
  getAttribute(name) { return this.attrs[name] ?? null; }
  setAttribute(name, value) { this.attrs[name] = String(value); }
  removeAttribute(name) { delete this.attrs[name]; }
  querySelector() { return null; }
  querySelectorAll() { return []; }
  focus() { this.focused = true; }
  fire(name, event = {}) {
    const listeners = this.listeners[name] || [];
    const fired = { ...event, target: this };
    fired.preventDefault = () => { fired.defaultPrevented = true; };
    for (const fn of listeners) fn(fired);
    return fired;
  }
}
function fixture() {
  const nodes = new Map();
  const tabs = tabTags.map(attrs => new Element(attrs));
  const views = tabTags.map(attrs => new Element({ id: 'view-' + attrs['data-tab'] }));
  const get = id => { if (!nodes.has(id)) nodes.set(id, new Element({ id })); return nodes.get(id); };
  for (const view of views) nodes.set(view.attrs.id, view);
  const document = { readyState: 'loading', getElementById: get, addEventListener() {},
    querySelectorAll: selector => selector === '.tab' ? tabs : selector === '.view' ? views : [] };
  const ctx = { document, fetch() { throw Error('Network not allowed in fixture'); } };
  vm.runInNewContext(exposed, ctx);
  const { state, setTab, bind } = ctx.tabTest;
  bind();
  setTab('timeline');
  return { state, tabs, views, setTab };
}
function selectedTab(f) {
  const selected = f.tabs.filter(tab => tab.getAttribute('aria-selected') === 'true');
  assert.equal(selected.length, 1);
  const stops = f.tabs.filter(tab => tab.getAttribute('tabindex') === '0');
  assert.equal(stops.length, 1);
  assert.equal(stops[0], selected[0]);
  const activeViews = f.views.filter(view => view.classList.contains('active'));
  assert.equal(activeViews.length, 1);
  assert.equal(activeViews[0].attrs.id, 'view-' + selected[0].getAttribute('data-tab'));
  return selected[0];
}
const byName = (f, name) => f.tabs.find(tab => tab.getAttribute('data-tab') === name);

test('initial markup has one selected tab stop and preserves tab/panel associations', () => {
  const selected = tabTags.filter(attrs => attrs['aria-selected'] === 'true');
  assert.equal(selected.length, 1);
  assert.equal(selected[0]['data-tab'], 'timeline');
  assert.equal(selected[0].tabindex, '0');
  for (const attrs of tabTags) {
    const panel = attrs['aria-selected'] === 'true' ? '0' : '-1';
    assert.equal(attrs.tabindex, panel);
    assert.equal(attrs['aria-controls'], 'view-' + attrs['data-tab']);
    assert.match(html, new RegExp(`id="${attrs['aria-controls']}"[^>]*role="tabpanel"`));
    assert.match(html, new RegExp(`aria-labelledby="${attrs.id}"`));
  }
});

test('ArrowRight and ArrowLeft move and activate with wrapping', () => {
  const f = fixture();
  selectedTab(f).fire('keydown', { key: 'ArrowRight' });
  assert.equal(selectedTab(f), byName(f, 'approvals'));
  assert.equal(byName(f, 'approvals').focused, true);
  byName(f, 'approvals').fire('keydown', { key: 'ArrowRight' });
  assert.equal(selectedTab(f), byName(f, 'diff'));
  byName(f, 'diff').fire('keydown', { key: 'ArrowRight' });
  assert.equal(selectedTab(f), byName(f, 'sessions'));
  byName(f, 'sessions').fire('keydown', { key: 'ArrowRight' });
  assert.equal(selectedTab(f), byName(f, 'timeline'));
  byName(f, 'timeline').fire('keydown', { key: 'ArrowLeft' });
  assert.equal(selectedTab(f), byName(f, 'sessions'));
  assert.equal(byName(f, 'sessions').focused, true);
  byName(f, 'sessions').fire('keydown', { key: 'ArrowLeft' });
  assert.equal(selectedTab(f), byName(f, 'diff'));
});

test('Home and End activate first and last tabs and move focus', () => {
  const f = fixture();
  byName(f, 'sessions').fire('keydown', { key: 'Home' });
  assert.equal(selectedTab(f), byName(f, 'timeline'));
  assert.equal(byName(f, 'timeline').focused, true);
  byName(f, 'timeline').fire('keydown', { key: 'End' });
  assert.equal(selectedTab(f), byName(f, 'sessions'));
  assert.equal(byName(f, 'sessions').focused, true);
});

test('handled keys prevent default and unrelated keys leave selection untouched', () => {
  const f = fixture();
  let event = byName(f, 'timeline').fire('keydown', { key: 'ArrowRight' });
  assert.equal(event.defaultPrevented, true);
  event = byName(f, 'approvals').fire('keydown', { key: 'a' });
  assert.notEqual(event.defaultPrevented, true);
  assert.equal(selectedTab(f), byName(f, 'approvals'));
  assert.equal(byName(f, 'approvals').focused, true);
  event = byName(f, 'approvals').fire('keydown', { key: 'ArrowDown' });
  assert.notEqual(event.defaultPrevented, true);
  assert.equal(selectedTab(f), byName(f, 'approvals'));
});

test('mouse activation keeps existing behavior and one roving tab stop', () => {
  const f = fixture();
  byName(f, 'diff').fire('click');
  assert.equal(selectedTab(f), byName(f, 'diff'));
  assert.equal(f.tabs.filter(tab => tab.listeners.click.length === 1).length, 4);
  assert.equal(f.tabs.filter(tab => tab.listeners.keydown.length === 1).length, 4);
  byName(f, 'sessions').fire('click');
  assert.equal(selectedTab(f), byName(f, 'sessions'));
  assert.equal(f.state.tab, 'sessions');
});
