// SPDX-License-Identifier: Apache-2.0
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {execFileSync} = require('node:child_process');

const source = process.env.BLACKBOX_SESSIONS_BASELINE
  ? execFileSync('git', ['show', process.env.BLACKBOX_SESSIONS_BASELINE + ':crates/bbox-ui/assets/app.js'], {encoding:'utf8'})
  : fs.readFileSync(path.join(__dirname,'../assets/app.js'),'utf8');
const marker = "  if (document.readyState === 'loading')";
const exposed = source.replace(marker, '  globalThis.sessionTest = {state, refreshAll, renderTimeline, renderSessions, bind, exportCommand, setTab};\n' + marker);
assert.notEqual(exposed, source);

class Element {
  constructor() {
    this.listeners = {}; this.textContent = ''; this.innerHTML = ''; this.value = '';
    this.open = false; this.style = {};
    this.attrs = {}; this.classList = {add(){}, remove(){}, toggle(){}};
    this.focused = false;
  }
  addEventListener(name, fn) { this.listeners[name] = fn; }
  setAttribute(name, value) { this.attrs[name] = String(value); }
  getAttribute(name) { return Object.prototype.hasOwnProperty.call(this.attrs, name) ? this.attrs[name] : null; }
  removeAttribute(name) { delete this.attrs[name]; }
  focus() { this.focused = true; if (this.ownerDocument) this.ownerDocument.activeElement = this; }
}
function fixture() {
  const nodes = new Map(), calls = [];
  const get = id => { if (!nodes.has(id)) nodes.set(id, new Element()); return nodes.get(id); };
  let document = {readyState:'loading',getElementById:get,addEventListener(){},querySelectorAll(){return [];},activeElement:null};
  const originalGet = get;
  const getWithOwner = id => { const node = originalGet(id); node.ownerDocument = document; return node; };
  let sessions = {status:200, body:{sessions:[]}}, status = {status:200, body:{}};
  const detail = {session:{id:'synthetic-1',status:'completed'},events:[{seq:1,kind:'llm_call',decision:'allow',provider:'Synthetic',model:'fixture',payload_json:'{}'}]};
  let detailAnswer = null;
  const ctx = {document,fetch: async (url, options) => {
    calls.push([url,options.method]);
    let answer;
    if(url==='/api/sessions') answer=sessions;
    else if(url==='/api/status') answer=status;
    else if(url==='/api/approvals') answer={status:200,body:{approvals:[]}};
    else if(url==='/api/sessions/synthetic-1') answer=detailAnswer || {status:200,body:detail};
    else throw new Error('unexpected synthetic request '+url);
    if(answer.error) throw new Error('synthetic transport failure');
    return {ok:answer.status===200,status:answer.status,text:async()=>typeof answer.raw==='string'?answer.raw:JSON.stringify(answer.body)};
  }};
  vm.runInNewContext(exposed,ctx);
  const {state,refreshAll,renderTimeline,renderSessions,bind,exportCommand,setTab}=ctx.sessionTest;
  getWithOwner('setupHarness').value='opencode';bind();setupSessionDom(getWithOwner, node => { node.ownerDocument = document; return node; });
  return {state,get:getWithOwner,document,calls,refreshAll,renderTimeline,renderSessions,exportCommand,
    sessions(value){sessions=value;},status(value){status=value;},detailEvents(value){detail.events=value;},detailResponse(value){detailAnswer=value;}};
}
const entry = {session:{id:'synthetic-1',status:'completed',harness:'fixture'},events_count:1};
const checks = f => {
  assert.match(f.get('sessionsList').innerHTML,/Session list unavailable/i);
  assert.doesNotMatch(f.get('sessionsList').innerHTML,/No sessions in this ledger yet/);
  assert.match(f.get('timelineCount').textContent,/unavailable/i);
  assert.match(f.get('setupEvidence').textContent,/unavailable/i);
  assert.equal(f.get('setupGuide').open,false);
};

function setupSessionDom(get, bindFocus) {
  const list = get('sessionsList');
  let cards = [];
  // Re-scan the rendered list like a browser would. A missing row returns null
  // so the product's surviving-row fallback is exercised.
  list.querySelector = selector => {
    const ids = [...list.innerHTML.matchAll(/data-session-id="([^"]+)"/g)].map(match => match[1]);
    if (selector === '[data-session-action]') {
      if (!list.innerHTML.includes('data-session-action')) return null;
      const action = new Element();
      action.ownerDocument = list.ownerDocument;
      action.setAttribute('data-session-action', 'select-current');
      bindFocus(action);
      cards.push(action);
      return action;
    }
    const id = selector.match(/data-session-id="([^"]+)"/)?.[1];
    if (!ids.includes(id)) return null;
    const card = new Element();
    card.ownerDocument = list.ownerDocument;
    card.setAttribute('data-session-id', id);
    bindFocus(card);
    cards.push(card);
    return card;
  };
  return {list, cards};
}

function clickSessionAction(list, name) {
  const action = new Element();
  action.ownerDocument = list.ownerDocument;
  action.setAttribute('data-session-action', name);
  list.listeners.click({target:{closest:selector => selector === '[data-session-action]' ? action : null}});
  return action;
}

test('initial loading does not claim an empty ledger or open onboarding',()=>{
  const f=fixture();f.renderTimeline(true);f.renderSessions();
  assert.match(f.get('sessionsList').innerHTML,/Loading sessions/i);
  assert.doesNotMatch(f.get('sessionsList').innerHTML,/No sessions in this ledger yet/);
  assert.equal(f.get('setupGuide').open,false);
});
test('transport failure is not a confirmed empty ledger',async()=>{
  const f=fixture();f.sessions({error:true});await f.refreshAll(false,true);checks(f);
});
test('HTTP failure is not a confirmed empty ledger',async()=>{
  const f=fixture();f.sessions({status:503,body:{error:{message:'synthetic'}}});await f.refreshAll(false,true);checks(f);
});
test('malformed or incomplete response never becomes empty or discards existing cache',async()=>{
  for(const answer of [{status:200,raw:'not-json'},{status:200,body:{}},{status:200,body:{sessions:null}},{status:200,body:{sessions:{}}},{status:200,body:{sessions:[null]}},{status:200,body:{sessions:[{session:{}}]}}]){
    const f=fixture();f.sessions(answer);await f.refreshAll(false,true);checks(f);
  }
});
test('actual successful empty list offers first-run guide once and clears unavailable state',async()=>{
  const f=fixture();f.sessions({error:true});await f.refreshAll(false,true);
  f.sessions({status:200,body:{sessions:[]}});await f.refreshAll(false,false);
  assert.match(f.get('sessionsList').innerHTML,/No sessions in this ledger yet/);
  assert.equal(f.get('timelineCount').textContent,'Showing 0 of 0 events');
  assert.match(f.get('setupEvidence').textContent,/No recorded sessions/);
  assert.equal(f.get('setupGuide').open,true);
  f.get('setupGuide').open=false;await f.refreshAll(false,false);
  assert.equal(f.get('setupGuide').open,false);
});
test('prior verified sessions remain visible and explicitly stale on failed poll, then recover',async()=>{
  const f=fixture();f.sessions({status:200,body:{sessions:[entry]}});await f.refreshAll(false,true);
  assert.match(f.get('sessionsList').innerHTML,/synthetic-1/);assert.equal(f.get('setupGuide').open,false);
  f.sessions({status:200,body:{unexpected:true}});await f.refreshAll(false,false);
  assert.match(f.get('sessionsList').innerHTML,/synthetic-1/);
  assert.match(f.get('sessionsList').innerHTML,/last loaded/i);
  assert.match(f.get('timelineCount').textContent,/unavailable/i);
  f.sessions({status:200,body:{sessions:[entry]}});await f.refreshAll(false,false);
  assert.doesNotMatch(f.get('sessionsList').innerHTML,/last loaded/i);
  assert.match(f.get('sessionsList').innerHTML,/synthetic-1/);
  assert.equal(f.get('setupGuide').open,false);
});
test('selected session route evidence continues to refer to exact selected detail on unrelated list failure',async()=>{
  const f=fixture();f.status({status:200,body:{session_id:'synthetic-1'}});
  f.sessions({status:200,body:{sessions:[entry],active_session_id:'synthetic-1'}});
  await f.refreshAll(false,true);assert.equal(f.state.viewSession,'synthetic-1');
  assert.match(f.get('setupEvidence').textContent,/LLM route event observed/);
  f.sessions({error:true});await f.refreshAll(false,false);
  assert.equal(f.state.viewSession,'synthetic-1');
  assert.match(f.get('setupEvidence').textContent,/LLM route event observed/);
  assert.equal(f.get('timelineCount').textContent,'Showing 1 of 1 events');
  assert.match(f.get('sessionsList').innerHTML,/last loaded/i);
  assert.ok(f.calls.every(([,method])=>method==='GET'));
});


test('historical zero-event detail never auto-opens onboarding when session list fails',async()=>{
  for (const failure of [{error:true},{status:503,body:{error:{message:'fixture unavailable'}}}]) {
    const f=fixture();
    f.state.viewSession='synthetic-1';f.state.activeSessionId='synthetic-live';
    f.detailEvents([]);f.sessions(failure);
    await f.refreshAll(false,true);
    assert.equal(f.state.viewSession,'synthetic-1');
    assert.equal(f.get('timelineCount').textContent,'Showing 0 of 0 events');
    assert.match(f.get('setupEvidence').textContent,/Last loaded session: 0 event/);
    assert.match(f.get('sessionsList').innerHTML,/Session list unavailable/);
    assert.equal(f.get('setupGuide').open,false);
    assert.equal(f.state.setupGuideOffered,false);
    f.sessions({status:200,body:{sessions:[entry],active_session_id:'synthetic-live'}});
    await f.refreshAll(false,false);
    assert.equal(f.get('setupGuide').open,false);
  }
});
test('sole active zero-event session may offer first-run only after successful list read',async()=>{
  const f=fixture();f.status({status:200,body:{session_id:'synthetic-1'}});
  f.detailEvents([]);f.sessions({error:true});
  await f.refreshAll(false,true);assert.equal(f.get('setupGuide').open,false);
  f.sessions({status:200,body:{sessions:[{...entry,events_count:0}],active_session_id:'synthetic-1'}});
  await f.refreshAll(false,false);assert.equal(f.get('setupGuide').open,true);
  f.get('setupGuide').open=false;await f.refreshAll(false,false);
  assert.equal(f.get('setupGuide').open,false);
});


test('fresh sole-active list cannot auto-offer from cached zero detail when current detail read fails',async()=>{
  for (const missing of [{error:true},{status:503,body:{error:{message:'fixture unavailable'}}},{status:200,body:{session:{id:'synthetic-1'},events:null}},{status:200,body:{session:{id:'other'},events:[]}}]) {
    const f=fixture();f.status({status:200,body:{session_id:'synthetic-1'}});
    f.detailEvents([]);f.sessions({error:true});
    await f.refreshAll(false,true);
    assert.equal(f.get('setupGuide').open,false);
    assert.match(f.get('setupEvidence').textContent,/Last loaded session: 0 event/);
    f.sessions({status:200,body:{sessions:[{...entry,events_count:0}],active_session_id:'synthetic-1'}});
    f.detailResponse(missing);await f.refreshAll(false,false);
    assert.equal(f.get('setupGuide').open,false);
    assert.equal(f.state.setupGuideOffered,false);
    assert.match(f.get('setupEvidence').textContent,/Last loaded session: 0 event/);
    f.detailResponse(null);await f.refreshAll(false,false);
    assert.equal(f.get('setupGuide').open,true);
  }
});

test('session cards are native buttons and expose selected state accessibly', () => {
  const f = fixture();
  f.state.sessions = [entry];
  f.state.sessionsLoad = 'ready';
  f.state.viewSession = 'synthetic-1';
  f.renderSessions();
  const html = f.get('sessionsList').innerHTML;
  assert.match(html, /<button type="button"[^>]*data-session-id="synthetic-1"/);
  assert.match(html, /aria-pressed="true"/);
  assert.doesNotMatch(html, /<div[^>]*data-session-id=/);
});
test('export command uses only a validated session id and safely falls back to latest', () => {
  const f = fixture();
  f.state.viewSession = 's_synthetic-1';
  assert.equal(f.exportCommand(), 'bbox export --session s_synthetic-1 --include-events --out blackbox-session.json');
  f.state.viewSession = 's_evil; touch /tmp/nope';
  assert.equal(f.exportCommand(), 'bbox export --session latest --include-events --out blackbox-session.json');
  f.state.viewSession = 's_valid_session-123';
  assert.equal(f.exportCommand(), 'bbox export --session s_valid_session-123 --include-events --out blackbox-session.json');
});

test('unchanged session polling does not rebuild focused session controls', () => {
  const f = fixture();
  f.state.sessions = [{ session: { id: 's_selected', status: 'running' }, events_count: 1 }];
  f.state.sessionsLoad = 'ready';
  f.state.viewSession = 's_selected';
  f.state.activeSessionId = 's_selected';
  f.renderSessions();
  const first = f.get('sessionsList').innerHTML;
  assert.match(first, /data-session-id="s_selected"/);
  f.get('sessionsList').innerHTML = 'focused-control-marker';
  f.renderSessions();
  assert.equal(f.get('sessionsList').innerHTML, 'focused-control-marker',
    'same server data must not replace a focused session control');
  f.state.sessions = [{ session: { id: 's_selected', status: 'running' }, events_count: 1 },
    { session: { id: 's_new', status: 'running' }, events_count: 1 }];
  f.renderSessions();
  assert.match(f.get('sessionsList').innerHTML, /s_new/);
});

test('confirmed empty session list offers an explicit local next action', async () => {
  const f=fixture();
  f.sessions({status:200,body:{sessions:[]}});
  await f.refreshAll(false,true);
  const html=f.get('sessionsList').innerHTML;
  assert.match(html,/No sessions in this ledger yet/);
  assert.match(html,/data-session-action="open-setup"/);
  assert.match(html,/does not start an agent/i);
  assert.match(html,/role="status"/);
  f.get('setupGuide').open=false;
  clickSessionAction(f.get('sessionsList'),'open-setup');
  assert.equal(f.get('setupGuide').open,true);
  assert.equal(f.state.tab,'timeline');
});

test('session list unavailable never masquerades as an empty ledger and retry uses refresh', async () => {
  const f=fixture();
  f.sessions({error:true});
  await f.refreshAll(false,true);
  const html=f.get('sessionsList').innerHTML;
  assert.match(html,/Session list unavailable/);
  assert.doesNotMatch(html,/No sessions in this ledger yet/);
  assert.match(html,/data-session-action="refresh"/);
  const before=f.calls.filter(([url])=>url==='/api/sessions').length;
  clickSessionAction(f.get('sessionsList'),'refresh');
  await new Promise(resolve=>setImmediate(resolve));
  assert.ok(f.calls.filter(([url])=>url==='/api/sessions').length>before);
});

test('session list distinguishes unselected and missing selections from zero events', async () => {
  for (const selected of [null, 'missing-session']) {
    const f=fixture();
    f.sessions({status:200,body:{sessions:[entry],active_session_id:'synthetic-1'}});
    f.state.viewSession=selected;
    await f.refreshAll(false,true);
    const html=f.get('sessionsList').innerHTML;
    assert.match(html, selected ? /Selected session is not in the current list/ : /No session selected/);
    assert.doesNotMatch(html,/No sessions in this ledger yet/);
    assert.match(html,/data-session-action="select-current"/);
    assert.match(html,selected ? /will not substitute a different session silently/ : /Choose a recorded session/);
  }
});

test('empty-state actions have styled, keyboard-reachable buttons', () => {
  const css=fs.readFileSync(path.join(__dirname,'../assets/styles.css'),'utf8');
  assert.match(css,/\.empty p\s*\{[^}]*max-width:\s*54ch/);
  assert.match(css,/\.empty-actions\s*\{[^}]*display:\s*flex/);
  assert.match(css,/\.empty-actions\s*\{[^}]*justify-content:\s*center/);
  const f=fixture();
  f.state.sessions=[]; f.state.sessionsLoad='ready'; f.state.viewSession=null;
  f.renderSessions();
  assert.match(f.get('sessionsList').innerHTML,/<button class="btn ghost sm" type="button" data-session-action="open-setup"/);
});

test('empty-state action selects the active session without silently substituting another', async () => {
  const f=fixture();
  f.sessions({status:200,body:{sessions:[entry],active_session_id:'synthetic-1'}});
  f.state.viewSession=null;
  await f.refreshAll(false,true);
  clickSessionAction(f.get('sessionsList'),'select-current');
  assert.equal(f.state.viewSession,'synthetic-1');
});

test('refresh restores focus to the same session button when it still exists', async () => {
  const f=fixture();
  f.sessions({status:200,body:{sessions:[entry]}}); await f.refreshAll(false,true);
  const list=f.get('sessionsList');
  const dom=setupSessionDom(f.get, card => card);
  const old=new Element(); old.setAttribute('data-session-id','synthetic-1');
  f.document.activeElement=old;
  f.state.restoreSessionFocusId='synthetic-1';
  f.state.lastSessionSig=''; // force a fresh render after refresh
  f.renderSessions();
  const restored=dom.cards[dom.cards.length-1];
  assert.equal(restored.getAttribute('data-session-id'),'synthetic-1');
  assert.equal(restored.focused,true);
});

test('refresh moves focus to a surviving session when the focused row disappears', async () => {
  const f=fixture();
  f.sessions({status:200,body:{sessions:[entry,{session:{id:'synthetic-2',status:'completed'},events_count:2}]}});
  await f.refreshAll(false,true);
  const dom=setupSessionDom(f.get, card => card);
  f.state.viewSession='synthetic-2';
  f.state.restoreSessionFocusId='synthetic-missing';
  f.state.lastSessionSig='';
  f.renderSessions();
  const restored=dom.cards.find(card => card.getAttribute('data-session-id')==='synthetic-2');
  assert.ok(restored, 'surviving session row must receive focus');
  assert.equal(restored.focused,true);
});
