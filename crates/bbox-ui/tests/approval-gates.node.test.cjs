// SPDX-License-Identifier: Apache-2.0
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const assets = path.join(__dirname, '../assets');
const source = fs.readFileSync(path.join(assets, 'app.js'), 'utf8');
const html = fs.readFileSync(path.join(assets, 'index.html'), 'utf8');
const css = fs.readFileSync(path.join(assets, 'styles.css'), 'utf8');
const entry = "  if (document.readyState === 'loading')";
assert.ok(source.includes(entry));
const exposed = source.replace(entry, `  globalThis.approvalTest = {
    state, approvalKind, approvalQuestions, questionKey, answerFor, setAnswer,
    clearAnswer, unansweredQuestions, responseForApproval, renderApprovals,
    approvalPanelSignature, setApprovalFilter, syncApprovalTabs, bindApprovalGates,
    decideApproval, firstMissingControl
  };
` + entry);
assert.notEqual(exposed, source);

class Element {
  constructor(attrs = {}) {
    this.attrs = { ...attrs };
    this.listeners = {};
    this.innerHTML = '';
    this.textContent = '';
    this.value = '';
    this.disabled = false;
    this.checked = false;
    this.focused = false;
    this.scrollTop = 0;
    this.style = {};
    this.tagName = (attrs.tag || 'div').toUpperCase();
    const classes = new Set((attrs.class || '').split(/\s+/).filter(Boolean));
    this.classList = {
      add: x => classes.add(x),
      remove: x => classes.delete(x),
      toggle: (x, force) => force === undefined
        ? (classes.has(x) ? classes.delete(x) : classes.add(x))
        : (force ? classes.add(x) : classes.delete(x)),
      contains: x => classes.has(x),
    };
  }
  addEventListener(name, fn) { (this.listeners[name] ||= []).push(fn); }
  getAttribute(name) { return this.attrs[name] ?? null; }
  setAttribute(name, value) { this.attrs[name] = String(value); }
  removeAttribute(name) { delete this.attrs[name]; }
  focus() { this.focused = true; }
  closest() { return null; }
  querySelectorAll() { return []; }
  appendChild(child) { this.lastChild = child; child.parentNode = this; return child; }
  removeChild(child) { if (this.lastChild === child) this.lastChild = null; }
  fire(name, event = {}) {
    const fired = { ...event, target: event.target || this };
    fired.preventDefault = () => { fired.defaultPrevented = true; };
    for (const fn of this.listeners[name] || []) fn(fired);
    return fired;
  }
}

function approval(id, kind, extra = {}) {
  return {
    id,
    session_id: 's_synthetic',
    ts_ms: 1000,
    expires_at_ms: Date.now() + 120000,
    tool_name: extra.tool_name || (kind === 'plan' ? 'plan' : kind === 'question' ? 'ask_user' : 'shell.exec'),
    summary: extra.summary || `${kind} summary`,
    risk_reason: extra.risk_reason || 'Human input required',
    payload_json: JSON.stringify(extra.payload || {}),
    rule_name: extra.rule_name || 'synthetic_gate',
    status: 'pending',
    decision: null,
    decided_by: null,
    decided_at_ms: null,
    kind,
    response_json: null,
  };
}

function fixture(options = {}) {
  const nodes = new Map();
  const tabs = ['plan', 'question', 'tool'].map(kind => new Element({
    'data-approval-filter': kind,
    id: `approvalTab${kind[0].toUpperCase()}${kind.slice(1)}`,
    role: 'tab',
  }));
  const panels = ['plan', 'question', 'tool'].map(kind => new Element({
    'data-approval-panel': kind,
    id: `approval-panel-${kind}`,
    'data-approval-scroll': kind,
    role: 'tabpanel',
  }));
  const badges = ['plan', 'question', 'tool'].map(kind => new Element({ 'data-approval-count': kind }));
  const ids = ['pendingWrap', 'pendingQuestions', 'pendingTools', 'approvalHistory',
    'approvalsCount', 'kpiPending', 'toasts'];
  const get = id => {
    if (!nodes.has(id)) nodes.set(id, new Element({ id }));
    return nodes.get(id);
  };
  for (const id of ids) get(id);
  get('pendingWrap').attrs['data-approval-scroll'] = 'plan';
  get('pendingQuestions').attrs['data-approval-scroll'] = 'question';
  get('pendingTools').attrs['data-approval-scroll'] = 'tool';
  const panelByKind = Object.fromEntries(['plan', 'question', 'tool'].map((kind, i) => [kind, panels[i]]));
  const scrollByKind = { plan: get('pendingWrap'), question: get('pendingQuestions'), tool: get('pendingTools') };
  let questionControls = [];
  const document = {
    readyState: 'loading',
    getElementById: get,
    createElement: (tag) => new Element({ tag }),
    addEventListener() {},
    querySelectorAll(selector) {
      if (selector === '[data-approval-filter]') return tabs;
      if (selector === '[data-approval-panel]') return panels;
      if (selector === '[data-question-key]') return questionControls;
      if (selector === '.tab') return [];
      return [];
    },
    querySelector(selector) {
      const count = selector.match(/^\[data-approval-count="([^"]+)"\]$/);
      if (count) return badges[['plan', 'question', 'tool'].indexOf(count[1])];
      const key = selector.match(/^\[data-question-key="([^"]+)"\]$/);
      if (key) return questionControls.find(c => c.getAttribute('data-question-key') === key[1]) || null;
      return null;
    },
  };
  const fetchCalls = [];
  const approvals = options.approvals || [];
  const ctx = {
    document,
    TextEncoder,
    setTimeout,
    clearTimeout,
    Date,
    console,
    fetch: async (url, init = {}) => {
      fetchCalls.push({ url, init, body: init.body ? JSON.parse(init.body) : null });
      if (url.endsWith('/decision')) {
        const id = url.split('/').slice(-2)[0];
        const found = approvals.find(a => a.id === id) || approval(id, 'tool');
        return { ok: true, status: 200, text: async () => JSON.stringify({ ...found, status: 'approved' }) };
      }
      if (url === '/api/approvals') {
        return { ok: true, status: 200, text: async () => JSON.stringify({ approvals }) };
      }
      if (url === '/api/status') {
        return { ok: true, status: 200, text: async () => JSON.stringify({}) };
      }
      if (url === '/api/sessions') {
        return { ok: true, status: 200, text: async () => JSON.stringify({ sessions: [], active_session_id: null }) };
      }
      if (url.startsWith('/api/sessions/')) {
        return { ok: true, status: 200, text: async () => JSON.stringify({ session: { id: 's_synthetic' }, events: [] }) };
      }
      return { ok: true, status: 200, text: async () => '{}' };
    },
  };
  vm.runInNewContext(exposed, ctx);
  const api = ctx.approvalTest;
  api.state.allApprovals = approvals;
  api.state.approvalIndex = new Map(approvals.map(a => [a.id, a]));
  api.state.allSessions = true;
  api.state.viewSession = 's_synthetic';
  api.state.loadedOnce = true;
  api.state.sessions = [];
  api.state.detail = { session: { id: 's_synthetic' }, events: [] };
  return {
    api, state: api.state, get, tabs, panels, badges, fetchCalls, approvals,
    document, scrollByKind,
    setQuestionControls(controls) { questionControls = controls; },
    panelByKind,
  };
}

function json(value) { return JSON.parse(JSON.stringify(value)); }
function tab(f, kind) { return f.tabs.find(t => t.getAttribute('data-approval-filter') === kind); }
function selectedTab(f) {
  const selected = f.tabs.filter(t => t.getAttribute('aria-selected') === 'true');
  assert.equal(selected.length, 1);
  const stops = f.tabs.filter(t => t.getAttribute('tabindex') === '0');
  assert.equal(stops.length, 1);
  assert.equal(stops[0], selected[0]);
  return selected[0];
}
function visiblePanel(f) {
  return f.panels.find(panel => panel.getAttribute('hidden') === null);
}

test('markup has three associated subtabs and independently scrollable panels', () => {
  const subtabs = [...html.matchAll(/<button\b[^>]*\brole="tab"[^>]*\bdata-approval-filter="([^"]+)"[^>]*>/g)];
  assert.deepEqual(subtabs.map(m => m[1]), ['plan', 'question', 'tool']);
  for (const kind of ['plan', 'question', 'tool']) {
    assert.match(html, new RegExp(`aria-controls="approval-panel-${kind}"`));
    assert.match(html, new RegExp(`id="approval-panel-${kind}"[^>]*role="tabpanel"`));
    assert.match(html, new RegExp(`data-approval-scroll="${kind}"`));
  }
  assert.match(css, /\.approval-panel-scroll\s*\{[^}]*max-height/s);
  assert.match(css, /\.approval-panel-scroll\s*\{[^}]*overflow-y:\s*auto/s);
  assert.match(css, /\.approval-panel-scroll\s*\{[^}]*overscroll-behavior:\s*contain/s);
});

test('trusted kind controls classification; tool-controlled payload cannot spoof plan/question', () => {
  const { api } = fixture();
  const hostile = approval('a1', 'tool', {
    payload: { kind: 'question', questions: [{ id: 'q', question: 'spoof' }] },
  });
  const q = approval('a2', 'question', {
    payload: { questions: [{ id: 'q', question: 'Deploy?', options: ['Yes', 'No'] }] },
  });
  const p = approval('a3', 'plan', { payload: { plan: '1. Test\n2. Ship' } });
  assert.equal(api.approvalKind(hostile), 'tool');
  assert.equal(api.approvalQuestions(hostile).length, 1);
  assert.equal(api.approvalKind(q), 'question');
  assert.equal(api.approvalKind(p), 'plan');
  assert.equal(api.approvalKind({ id: 'legacy', kind: undefined, payload_json: '{}' }), 'tool');
});

test('subtabs use roving focus and programmatic changes synchronize every panel', () => {
  const f = fixture();
  f.api.bindApprovalGates();
  f.api.syncApprovalTabs();
  assert.equal(tab(f, 'plan'), selectedTab(f));
  tab(f, 'plan').fire('keydown', { key: 'ArrowRight' });
  assert.equal(tab(f, 'question'), selectedTab(f));
  assert.equal(tab(f, 'question').focused, true);
  assert.equal(visiblePanel(f), f.panelByKind.question);
  tab(f, 'question').fire('keydown', { key: 'End' });
  assert.equal(tab(f, 'tool'), selectedTab(f));
  tab(f, 'tool').fire('keydown', { key: 'Home' });
  assert.equal(tab(f, 'plan'), selectedTab(f));
  const plan = approval('plan_tab', 'plan', { payload: { plan: 'Tab test plan' } });
  f.state.allApprovals = [plan];
  f.state.approvalIndex = new Map([[plan.id, plan]]);
  f.api.setApprovalFilter('tool');
  assert.equal(tab(f, 'tool'), selectedTab(f));
  assert.equal(visiblePanel(f), f.panelByKind.tool);
  f.panels.forEach(panel => {
    assert.equal(panel.classList.contains('active'), panel === f.panelByKind.tool);
  });
});

test('three categories render separately with counts and preserve independent scroll positions', () => {
  const plan = approval('plan1', 'plan', { payload: { plan: 'Review the plan' } });
  const question = approval('q1', 'question', {
    payload: { questions: [{ id: 'deploy', question: 'Deploy now?', options: ['Yes', 'No'] }] },
  });
  const tool = approval('tool1', 'tool', { payload: { command: 'echo synthetic' } });
  const f = fixture({ approvals: [plan, question, tool] });
  f.api.state.approvalFilter = 'tool';
  f.api.syncApprovalTabs();
  f.api.renderApprovals();
  assert.equal(f.get('pendingWrap').innerHTML.includes('Review the plan'), true);
  assert.equal(f.get('pendingQuestions').innerHTML.includes('Deploy now?'), true);
  assert.equal(f.get('pendingTools').innerHTML.includes('echo synthetic'), true);
  assert.equal(f.badges[0].textContent, '1');
  assert.equal(f.badges[1].textContent, '1');
  assert.equal(f.badges[2].textContent, '1');
  f.scrollByKind.plan.scrollTop = 37;
  f.scrollByKind.question.scrollTop = 81;
  f.scrollByKind.tool.scrollTop = 112;
  f.api.renderApprovals();
  assert.equal(f.scrollByKind.plan.scrollTop, 37);
  assert.equal(f.scrollByKind.question.scrollTop, 81);
  assert.equal(f.scrollByKind.tool.scrollTop, 112);
});

test('option and free-text answers coexist without sentinel collisions and preserve multiline text', () => {
  const q = approval('q_answers', 'question', {
    payload: { questions: [
      { id: 'duplicate', question: 'First', options: [{ label: 'Literal', value: '__other__literal' }] },
      { id: 'duplicate', question: 'Second', allow_other: true, options: ['A', 'B'] },
      { id: 'notes', question: 'Notes', required: false },
    ] },
  });
  const f = fixture({ approvals: [q] });
  f.api.setAnswer(q, 0, 'option', '__other__literal');
  assert.equal(f.api.answerFor(q, 0).value, '__other__literal');
  f.api.setAnswer(q, 0, 'text', 'line one\nline two\twith tab');
  f.api.setAnswer(q, 1, 'option', 'A');
  const response = f.api.responseForApproval(q, 'allow_once');
  assert.equal(response.answers['duplicate#1'], 'line one\nline two\twith tab');
  assert.equal(response.answers['duplicate#2'], 'A');
  assert.equal(response.answers.notes, undefined);
  f.api.clearAnswer(q, 0);
  assert.equal(f.api.answerFor(q, 0).value, '');
  assert.equal(f.api.unansweredQuestions(q).length, 1);
});

test('required questions block approval and focus the first missing control; deny stays available', async () => {
  const q = approval('q_required', 'question', {
    payload: { questions: [
      { id: 'first', question: 'First required', options: ['One'] },
      { id: 'optional', question: 'Optional', required: false },
      { id: 'second', question: 'Second required', options: ['Two'] },
    ] },
  });
  const f = fixture({ approvals: [q] });
  const optional = new Element({ 'data-question-key': 'optional', type: 'radio' });
  const first = new Element({ 'data-question-key': 'first', type: 'radio' });
  const second = new Element({ 'data-question-key': 'second', type: 'radio' });
  const card = new Element({ 'data-approval-card': q.id });
  for (const control of [optional, first, second]) {
    control.closest = selector => selector === `[data-approval-card="${q.id}"]` ? card : null;
  }
  f.setQuestionControls([optional, first, second]);
  await f.api.decideApproval(q.id, 'allow_once', false);
  assert.equal(f.fetchCalls.filter(call => call.url.endsWith('/decision')).length, 0);
  assert.deepEqual(json(f.state.approvalErrors.get(q.id)), ['first', 'second']);
  assert.equal(first.focused, true);
  assert.equal(optional.focused, false);
  assert.match(f.get('pendingQuestions').innerHTML, /aria-required="true"/);
  assert.match(f.get('pendingQuestions').innerHTML, /role="alert"/);
  await f.api.decideApproval(q.id, 'deny', false);
  const denied = f.fetchCalls.find(call => call.url.endsWith('/decision'));
  assert.equal(denied.body.decision, 'deny');
  assert.equal(denied.body.halt, false);
  assert.deepEqual(json(denied.body.response.answers), {});
});

test('decision body carries bounded structured response and non-tool denials never halt', async () => {
  const plan = approval('plan_response', 'plan', { payload: { plan: 'Safe plan' } });
  const f = fixture({ approvals: [plan] });
  f.api.setAnswer(plan, 0, 'text', 'unused');
  f.state.approvalFeedback.set(plan.id, { note: 'Looks safe, but add rollback verification.' });
  await f.api.decideApproval(plan.id, 'deny', false);
  const call = f.fetchCalls.find(c => c.url.endsWith('/decision'));
  assert.equal(call.body.halt, false);
  assert.equal(call.body.response.kind, 'plan');
  assert.equal(call.body.response.decision, 'deny');
  assert.equal(call.body.response.feedback.sentiment, 'rejected');
  assert.match(call.body.response.feedback.note, /rollback verification/);
  assert.ok(new TextEncoder().encode(JSON.stringify(call.body.response)).length <= 32 * 1024);
  assert.equal(f.state.approvalFeedback.has(plan.id), false);
});

test('oversized multibyte answers stay below the server byte limit', () => {
  const q = approval('q_large', 'question', {
    payload: { questions: [{ id: 'large', question: 'Large answer' }] },
  });
  const f = fixture({ approvals: [q] });
  f.api.setAnswer(q, 0, 'text', '🙂漢字'.repeat(12000));
  f.state.approvalFeedback.set(q.id, { note: '回饋'.repeat(2000) });
  const response = f.api.responseForApproval(q, 'allow_once');
  const bytes = new TextEncoder().encode(JSON.stringify(response)).length;
  assert.ok(bytes <= 32 * 1024, `response was ${bytes} bytes`);
  assert.equal(response.decision, 'allow_once');
  assert.equal(typeof response.answers, 'object');
});

test('typing updates stay in the active textarea and do not rebuild the panel', () => {
  const q = approval('q_focus', 'question', {
    payload: { questions: [{ id: 'notes', question: 'Notes', allow_other: true, options: ['A', 'B'] }] },
  });
  const f = fixture({ approvals: [q] });
  f.api.state.approvalFilter = 'question';
  f.api.syncApprovalTabs();
  f.api.renderApprovals();
  const before = f.get('pendingQuestions').innerHTML;
  f.api.setAnswer(q, 0, 'text', 'active typing');
  f.state.approvalFeedback.set(q.id, { note: 'still editing' });
  f.api.renderApprovals();
  assert.match(f.get('pendingQuestions').innerHTML, /active typing/);
  assert.match(f.get('pendingQuestions').innerHTML, /still editing/);
  assert.equal(f.get('pendingQuestions').innerHTML === before, false);
  const signature = f.state.approvalPanelSigs.question;
  f.api.renderApprovals();
  assert.equal(f.state.approvalPanelSigs.question, signature);
});

test('polling does not rebuild an actively edited textarea and catches up after focus leaves', () => {
  const q = approval('q_focus_guard', 'question', {
    payload: { questions: [{ id: 'notes', question: 'Notes', allow_other: true, options: ['A'] }] },
  });
  const f = fixture({ approvals: [q] });
  f.api.state.approvalFilter = 'question';
  f.api.syncApprovalTabs();
  f.api.renderApprovals();
  const textarea = new Element({ tag: 'textarea' });
  const panel = f.get('pendingQuestions');
  panel.contains = node => node === textarea;
  f.document.activeElement = textarea;
  f.api.setAnswer(q, 0, 'text', 'editing in progress');
  const frozen = panel.innerHTML;
  f.api.renderApprovals();
  assert.equal(panel.innerHTML, frozen);
  assert.equal(f.api.approvalPanelSignature([q]).includes('editing in progress'), true);
  f.document.activeElement = null;
  f.api.renderApprovals();
  assert.match(panel.innerHTML, /editing in progress/);
});

test('feedback and answers survive ordinary polling rerenders but clear after success', async () => {
  const q = approval('q_persist', 'question', {
    payload: { questions: [{ id: 'why', question: 'Why?', options: ['A', 'B'] }] },
  });
  const f = fixture({ approvals: [q] });
  f.api.setAnswer(q, 0, 'option', 'A');
  f.state.approvalFeedback.set(q.id, { note: 'Remember this context' });
  f.api.renderApprovals();
  const first = f.get('pendingQuestions').innerHTML;
  f.api.renderApprovals();
  assert.equal(f.get('pendingQuestions').innerHTML, first);
  assert.match(first, /Remember this context/);
  await f.api.decideApproval(q.id, 'allow_once', false);
  assert.equal(f.state.approvalAnswers.has(q.id), false);
  assert.equal(f.state.approvalFeedback.has(q.id), false);
});

test('hostile question and payload text is escaped in rendered panels', () => {
  const q = approval('q_xss', 'question', {
    summary: '<img src=x onerror=alert(1)>',
    payload: {
      raw: '</pre><script>alert(1)</script>',
      questions: [{
        id: 'x" autofocus onfocus="alert(1)',
        question: '</legend><img src=x onerror=alert(2)>',
        options: [{ label: '"><svg onload=alert(3)>', value: '</textarea><script>alert(4)</script>' }],
        allow_other: true,
      }],
    },
  });
  const f = fixture({ approvals: [q] });
  f.api.renderApprovals();
  const rendered = f.get('pendingQuestions').innerHTML;
  assert.doesNotMatch(rendered, /<script>alert/);
  assert.doesNotMatch(rendered, /<img src=x/);
  assert.doesNotMatch(rendered, /<svg onload/);
  assert.match(rendered, /&lt;img src=x/);
  assert.match(rendered, /&lt;\/textarea&gt;/);
});
