// SPDX-License-Identifier: Apache-2.0
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const assets = path.join(__dirname, '../assets');
const source = fs.readFileSync(path.join(assets, 'app.js'), 'utf8');
const html = fs.readFileSync(path.join(assets, 'index.html'), 'utf8');

test('inactive tabpanels are hidden and inert in initial markup', () => {
  for (const name of ['approvals', 'diff', 'sessions']) {
    const match = html.match(new RegExp(`<section[^>]*id="view-${name}"[^>]*>`));
    assert.ok(match, name);
    assert.match(match[0], /hidden/);
    assert.match(match[0], /inert/);
    assert.match(match[0], /aria-hidden="true"/);
  }
  const active = html.match(/<section[^>]*id="view-timeline"[^>]*>/)[0];
  assert.doesNotMatch(active, /hidden/);
  assert.doesNotMatch(active, /inert/);
  assert.doesNotMatch(active, /aria-hidden/);
});

test('setTab maintains hidden, inert and aria-hidden on every panel', () => {
  const entry = "  if (document.readyState === 'loading')";
  const exposed = source.replace(entry, '  globalThis.panelTest = { state, setTab };\n' + entry);
  assert.notEqual(exposed, source);
  const views = ['timeline', 'approvals', 'diff', 'sessions'].map((name) => {
    const classes = new Set(name === 'timeline' ? ['active'] : []);
    const attrs = {};
    return {
      attrs,
      classList: {
        toggle(key, force) { if (force) classes.add(key); else classes.delete(key); },
        contains(key) { return classes.has(key); },
      },
      setAttribute(key, value) { attrs[key] = String(value); },
      removeAttribute(key) { delete attrs[key]; },
      id: 'view-' + name,
    };
  });
  const tabs = views.map((view) => ({
    attrs: { 'data-tab': view.id.slice(5) },
    classList: { toggle() {} },
    setAttribute(key, value) { this.attrs[key] = String(value); },
    getAttribute(key) { return this.attrs[key] ?? null; },
  }));
  const document = {
    readyState: 'loading',
    addEventListener() {},
    getElementById() { return { classList: { toggle() {}, remove() {} }, textContent: '', style: {}, addEventListener() {} }; },
    querySelectorAll(selector) { return selector === '.view' ? views : selector === '.tab' ? tabs : []; },
  };
  const ctx = { document, fetch() { throw new Error('network not allowed'); } };
  vm.runInNewContext(exposed, ctx);
  ctx.panelTest.setTab('sessions');
  for (const view of views) {
    const active = view.id === 'view-sessions';
    assert.equal(view.classList.contains('active'), active);
    assert.equal(view.attrs.hidden, active ? undefined : '');
    assert.equal(view.attrs.inert, active ? undefined : '');
    assert.equal(view.attrs['aria-hidden'], active ? 'false' : 'true');
  }
});
