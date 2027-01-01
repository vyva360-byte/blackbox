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
const exposed = source.replace(entry,
  '  globalThis.inspectorTest = { state, renderTimeline };\n' + entry);

class Element {
  constructor() {
    this.attrs = {};
    this.textContent = '';
    this.innerHTML = '';
    this.value = '';
    this.disabled = false;
    const classes = new Set();
    this.classList = {
      add: (name) => classes.add(name),
      remove: (name) => classes.delete(name),
      contains: (name) => classes.has(name),
    };
  }
  setAttribute(name, value) { this.attrs[name] = String(value); }
  getAttribute(name) { return this.attrs[name] ?? null; }
  removeAttribute(name) { delete this.attrs[name]; }
  addEventListener(name, fn) { this.listeners[name] = fn; }
}

function fixture() {
  const nodes = new Map();
  const get = (id) => {
    if (!nodes.has(id)) nodes.set(id, new Element());
    return nodes.get(id);
  };
  const document = {
    readyState: 'loading',
    getElementById: get,
    addEventListener() {},
    querySelectorAll: () => [],
  };
  const context = {
    document,
    navigator: { clipboard: { writeText: async () => {} } },
    setTimeout: () => 0,
    clearTimeout: () => {},
    fetch() { throw new Error('No network in fictional fixture'); },
  };
  vm.runInNewContext(exposed, context);
  const { state, renderTimeline } = context.inspectorTest;
  state.viewSession = 'fictional-session';
  state.loadedOnce = true;
  state.detail = {
    session: { id: 'fictional-session' },
    events: [
      { seq: 1, kind: 'llm_call', decision: 'allow', payload_json: '{}' },
      { seq: 2, kind: 'tool_call', decision: 'allow', tool_name: 'Read', payload_json: '{}' },
      { seq: 3, kind: 'tool_call', decision: 'redact', tool_name: 'Write', payload_json: '{}' },
    ],
  };
  return { state, get, renderTimeline };
}

test('timeline has a separate atomic polite live region with visually hidden styling', () => {
  assert.match(html, /id="timelineNewEvents"[^>]*role="status"[^>]*aria-live="polite"[^>]*aria-atomic="true"/);
  assert.doesNotMatch(html, /id="timelineList"[^>]*aria-live/);
  const css = fs.readFileSync(path.join(assets, 'styles.css'), 'utf8');
  assert.match(css, /\.sr-only\s*\{[^}]*clip:\s*rect\(0,\s*0,\s*0,\s*0\)/);
});

test('initial hydration and unchanged polling do not announce old events', () => {
  const f = fixture();
  f.renderTimeline(true);
  assert.equal(f.get('timelineNewEvents').textContent, '');
  f.renderTimeline(false);
  assert.equal(f.get('timelineNewEvents').textContent, '');
});

test('only appended events are announced exactly once', () => {
  const f = fixture();
  f.renderTimeline(true);
  f.state.detail.events.push(
    { seq: 4, kind: 'tool_call', decision: 'allow', tool_name: 'New', payload_json: '{}' },
    { seq: 5, kind: 'llm_blocked', decision: 'block', payload_json: '{}' },
  );
  f.renderTimeline(false);
  assert.equal(f.get('timelineNewEvents').textContent, '2 new events recorded.');
  f.renderTimeline(false);
  assert.equal(f.get('timelineNewEvents').textContent, '2 new events recorded.');
  f.state.detail.events.push(
    { seq: 6, kind: 'tool_call', decision: 'allow', tool_name: 'One', payload_json: '{}' },
  );
  f.renderTimeline(false);
  assert.equal(f.get('timelineNewEvents').textContent, '1 new event recorded.');
});

test('search and filters do not cause live announcements', () => {
  const f = fixture();
  f.renderTimeline(true);
  f.state.timelineQuery = 'no-such-event';
  f.state.filter = 'blocked';
  f.renderTimeline(false);
  assert.equal(f.get('timelineNewEvents').textContent, '');
  f.state.timelineQuery = '';
  f.state.filter = 'all';
  f.renderTimeline(false);
  assert.equal(f.get('timelineNewEvents').textContent, '');
});

test('a different session detail cannot announce into the selected session', () => {
  const f = fixture();
  f.renderTimeline(true);
  f.state.viewSession = 'another-fictional-session';
  f.state.detail = {
    session: { id: 'stale-fictional-session' },
    events: [{ seq: 99, kind: 'tool_call', decision: 'allow', payload_json: '{}' }],
  };
  f.renderTimeline(false);
  assert.equal(f.get('timelineNewEvents').textContent, '');
  assert.equal(f.state.timelineAnnouncedSeq, 3);
});

test('empty sessions reset the cursor and the next loaded session starts silently', () => {
  const f = fixture();
  f.renderTimeline(true);
  f.state.detail = { session: { id: 'fictional-session' }, events: [] };
  f.renderTimeline(false);
  assert.equal(f.state.timelineAnnouncedSeq, 0);
  f.state.detail = {
    session: { id: 'fictional-session' },
    events: [{ seq: 1, kind: 'llm_call', decision: 'allow', payload_json: '{}' }],
  };
  f.renderTimeline(false);
  assert.equal(f.get('timelineNewEvents').textContent, '');
});
