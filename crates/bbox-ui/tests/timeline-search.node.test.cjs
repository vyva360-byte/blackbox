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
const exposed = source.replace(entry, "  globalThis.inspectorTest = { state, renderTimeline, bind };\n" + entry);

class Element {
  constructor(attrs = {}) {
    this.attrs = attrs; this.listeners = {}; this.textContent = ''; this.innerHTML = '';
    this.value = ''; this.disabled = false; this.focused = false;
    const classes = new Set();
    this.classList = { add: x => classes.add(x), remove: x => classes.delete(x),
      toggle: (x, force) => force ? classes.add(x) : classes.delete(x), contains: x => classes.has(x) };
  }
  addEventListener(name, fn) { this.listeners[name] = fn; }
  getAttribute(name) { return this.attrs[name] ?? null; }
  setAttribute(name, value) { this.attrs[name] = value; }
  removeAttribute(name) { delete this.attrs[name]; }
  fire(name, event = {}) { this.listeners[name]?.({ target: this, ...event }); }
  focus() { this.focused = true; }
}
function fixture() {
  const nodes = new Map(), fetchCalls = [];
  const filters = ['all', 'llm', 'tool', 'blocked'].map(x => new Element({ 'data-filter': x }));
  const get = id => { if (!nodes.has(id)) nodes.set(id, new Element()); return nodes.get(id); };
  const document = { readyState: 'loading', getElementById: get, addEventListener() {},
    querySelectorAll: selector => selector === '#eventFilters .chip-btn' ? filters : [] };
  const ctx = { document, fetch() { fetchCalls.push(1); throw Error('Network not allowed in fixture'); } };
  vm.runInNewContext(exposed, ctx);
  const { state, renderTimeline, bind } = ctx.inspectorTest;
  bind();
  state.viewSession = 'synthetic-session'; state.loadedOnce = true;
  state.detail = { session: { id: state.viewSession }, events: [
    { seq: 1, kind: 'llm_call', decision: 'allow', provider: 'Synthetic', model: 'Blue Model', payload_json: '{"unshown":"private-fixture-marker"}' },
    { seq: 2, kind: 'tool_call', decision: 'redact', tool_name: 'Read Report', redacted_count: 1, payload_json: '{}' },
    { seq: 3, kind: 'llm_blocked', decision: 'block', provider: 'Synthetic', model: 'Red Model', payload_json: '{}' },
  ] };
  renderTimeline(true);
  const search = value => { get('timelineSearch').value = value; get('timelineSearch').fire('input'); };
  const choose = filter => { const btn = filters.find(b => b.attrs['data-filter'] === filter);
    get('eventFilters').fire('click', { target: { closest: () => btn } }); };
  const seqs = () => [...get('timelineList').innerHTML.matchAll(/data-seq="(\d+)"/g)].map(m => Number(m[1]));
  return { state, get, filters, renderTimeline, search, choose, seqs, fetchCalls };
}

test('timeline search controls have explicit label, accessible count and clear control', () => {
  assert.match(html, /<label[^>]*for="timelineSearch"/);
  assert.match(html, /id="timelineCount"[^>]*role="status"/);
  assert.match(html, /id="clearTimelineSearch"/);
});
test('metadata query combines terms case-insensitively and displays actual counts', () => {
  const f = fixture(); f.search('synthetic BLUE');
  assert.deepEqual(f.seqs(), [1]);
  assert.equal(f.get('timelineCount').textContent, 'Showing 1 of 3 events');
  assert.equal(f.fetchCalls.length, 0);
});
test('sequence lookup supports padded display and query does not search raw payload', () => {
  const f = fixture(); f.search('#00002'); assert.deepEqual(f.seqs(), [2]);
  f.search('private-fixture-marker'); assert.deepEqual(f.seqs(), []);
  assert.match(f.get('timelineEmpty').innerHTML, /No events match/);
});
test('category and query intersect, and clear search preserves selected category', () => {
  const f = fixture(); f.choose('llm'); f.search('Read Report'); assert.deepEqual(f.seqs(), []);
  f.get('clearTimelineSearch').fire('click');
  assert.deepEqual(f.seqs(), [3,1]); assert.equal(f.state.filter, 'llm');
  assert.equal(f.get('timelineSearch').value, '');
  assert.equal(f.get('timelineSearch').focused, true);
  assert.equal(f.get('clearTimelineSearch').disabled, true);
  assert.equal(f.filters[1].attrs['aria-pressed'], 'true');
  assert.equal(f.filters[0].attrs['aria-pressed'], 'false');
});
test('zero matching events and new nonmatching events update count without losing query', () => {
  const f = fixture(); f.search('unknown');
  assert.equal(f.get('timelineCount').textContent, 'Showing 0 of 3 events');
  f.state.detail.events.push({ seq: 4, kind: 'tool_call', tool_name: 'Other', decision: 'allow', payload_json: '{}' });
  f.renderTimeline(false); assert.equal(f.get('timelineCount').textContent, 'Showing 0 of 4 events');
  assert.equal(f.get('timelineSearch').value, 'unknown');
  f.state.detail.events.push({ seq: 5, kind: 'tool_call', tool_name: 'Unknown', decision: 'allow', payload_json: '{}' });
  f.renderTimeline(false); assert.deepEqual(f.seqs(), [5]);
  assert.equal(f.get('timelineCount').textContent, 'Showing 1 of 5 events');
});
test('empty loaded session is distinct from connecting and search misses', () => {
  const f = fixture(); f.state.detail = { session: { id: f.state.viewSession }, events: [] }; f.renderTimeline(false);
  assert.equal(f.get('timelineCount').textContent, 'Showing 0 of 0 events');
  assert.match(f.get('timelineEmpty').innerHTML, /No events recorded yet/);
  f.state.viewSession = null; f.state.loadedOnce = false; f.renderTimeline(false);
  assert.equal(f.get('timelineCount').textContent, 'Waiting for session data');
});

test('pending selected session never reports an empty ledger prematurely', () => {
  const f = fixture(); f.search('read');
  f.state.viewSession = 'other-synthetic-session'; f.state.detail = null;
  f.renderTimeline(false);
  assert.deepEqual(f.seqs(), []);
  assert.equal(f.get('timelineCount').textContent, 'Waiting for session data');
  assert.match(f.get('timelineEmpty').innerHTML, /Loading selected session/);
  f.state.detail = { session: { id: f.state.viewSession }, events: [] };
  f.renderTimeline(false);
  assert.equal(f.get('timelineCount').textContent, 'Showing 0 of 0 events');
  assert.match(f.get('timelineEmpty').innerHTML, /No events recorded yet/);
  assert.equal(f.get('timelineSearch').value, 'read');
});
test('a late detail for another session cannot show its rows or counts under current session', () => {
  const f = fixture(); f.state.viewSession = 'other-synthetic-session';
  f.renderTimeline(false);
  assert.deepEqual(f.seqs(), []);
  assert.equal(f.get('timelineCount').textContent, 'Waiting for session data');
});

test('payload controls expose their region and expand in place', () => {
  const f = fixture();
  const html = f.get('timelineList').innerHTML;
  assert.match(html, /data-toggle-seq="1"/);
  assert.match(html, /aria-controls="event-payload-1"/);
  assert.match(html, /aria-expanded="false"/);
  assert.match(html, /aria-label="Show payload for event #00001"/);
  assert.match(html, /id="event-payload-1"/);
  assert.match(html, /role="region"/);
  assert.match(html, /id="event-payload-1"[^>]*hidden/);
});

test('payload toggle preserves button identity and does not rebuild on the next poll', () => {
  const f = fixture();
  const payload = new Element();
  payload.attrs.hidden = '';
  const article = { querySelector: selector => selector === '.event-payload' ? payload : null };
  const button = new Element({ 'data-toggle-seq': '1', 'aria-expanded': 'false' });
  button.closest = selector => selector === '[data-seq]' ? article : null;
  f.get('timelineList').fire('click', { target: { closest: () => button } });
  assert.equal(button.attrs['aria-expanded'], 'true');
  assert.equal(button.attrs['aria-label'], 'Hide payload for event #00001');
  assert.equal(button.textContent, 'Hide payload');
  assert.equal(payload.attrs.hidden, undefined);
  assert.equal(f.state.expandedEvents.has(1), true);
  const listHtmlAfterToggle = f.get('timelineList').innerHTML;
  f.renderTimeline(false);
  assert.equal(f.get('timelineList').innerHTML, listHtmlAfterToggle);
  assert.equal(f.state.expandedEvents.has(1), true);
});
