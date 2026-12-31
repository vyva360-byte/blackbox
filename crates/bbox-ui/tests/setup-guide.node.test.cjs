// SPDX-License-Identifier: Apache-2.0
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {execFileSync} = require('node:child_process');

const assets = path.join(__dirname, '../assets');
const read = (name) => process.env.BLACKBOX_SETUP_BASELINE
  ? execFileSync('git', ['show', process.env.BLACKBOX_SETUP_BASELINE + ':crates/bbox-ui/assets/' + name], {encoding:'utf8'})
  : fs.readFileSync(path.join(assets,name),'utf8');
const source = read('app.js');
const html = read('index.html');
const entry = "  if (document.readyState === 'loading')";
const exposed = source.replace(entry, "  globalThis.setupTest = { state, renderTimeline, bind, setupCommand: typeof setupCommand === 'function' ? setupCommand : null, setupEvidence: typeof setupEvidence === 'function' ? setupEvidence : null, setupProgressModel: typeof setupProgressModel === 'function' ? setupProgressModel : null };\n" + entry);

class Element {
  constructor() {
    this.listeners = {}; this.textContent = ''; this.innerHTML = ''; this.value = ''; this.open = false;
    this.classList = { add() {}, remove() {}, toggle() {} }; this.attrs = {}; this.disabled = false;
  }
  addEventListener(name,fn) { this.listeners[name]=fn; }
  getAttribute(name) { return this.attrs[name] ?? null; }
  setAttribute(name,value) { this.attrs[name]=String(value); }
  removeAttribute(name) { delete this.attrs[name]; }
  fire(name) { this.listeners[name]?.({target:this}); }
}
function fixture() {
  const nodes=new Map(), calls=[];
  const get=id=>{if(!nodes.has(id))nodes.set(id,new Element());return nodes.get(id);};
  const document={readyState:'loading',getElementById:get,addEventListener(){},querySelectorAll(){return [];}};
  const copied=[];
  const ctx={document,fetch(){calls.push(1);throw Error('Network forbidden');},navigator:{clipboard:{async writeText(value){copied.push(value);}}}};
  vm.runInNewContext(exposed,ctx);
  const {state,renderTimeline,bind,setupCommand,setupEvidence,setupProgressModel}=ctx.setupTest;
  get('setupHarness').value='opencode';bind();
  return {state,renderTimeline,setupCommand,setupEvidence,setupProgressModel,get,calls,copied};
}
const detail=(id,events)=>({session:{id},events});
test('guide is accessible and clearly manual, local first check does not claim provider success',()=>{
  assert.match(html,/<details[^>]*id="setupGuide"/);
  assert.match(html,/<label[^>]*for="setupHarness"/);
  assert.match(html,/id="setupEvidence"[^>]*role="status"/);
  assert.match(html,/Nothing here starts an agent, reads credentials, or makes provider requests/);
  assert.match(html,/bbox ui --headless-smoke/);
  assert.match(html,/not provider or harness connectivity/);
  assert.match(html,/not proof that the provider succeeded/);
});
test('all seven exact harness commands choose a free port and fixed guarded example',()=>{
  const f=fixture();assert.ok(f.setupCommand);
  for(const h of ['opencode','claude','codex','grok','hermes','openclaw','deepseek-harness'])
    assert.equal(f.setupCommand(h),'bbox wrap --port 0 --policy balanced --budget 5.00 -- '+h);
});
test('unknown executable, shell punctuation and manual selection never become commands',()=>{
  const f=fixture();assert.ok(f.setupCommand);
  for(const h of ['manual','other','opencode; echo marker','../test','constructor','__proto__',''])
    assert.equal(f.setupCommand(h),'No automatic command. Run bbox wrap --help and consult your client configuration.');
});
test('guide selector updates visible example without network or execution',()=>{
  const f=fixture();assert.equal(f.get('setupCommand').textContent,'bbox wrap --port 0 --policy balanced --budget 5.00 -- opencode');
  f.get('setupHarness').value='codex';f.get('setupHarness').fire('change');
  assert.match(f.get('setupCommand').textContent,/-- codex$/);
  f.get('setupHarness').value='manual';f.get('setupHarness').fire('change');
  assert.match(f.get('setupCommand').textContent,/No automatic command/);assert.equal(f.calls.length,0);
});
test('stale, missing or malformed detail never qualifies current session',()=>{
  const f=fixture();assert.ok(f.setupEvidence);
  for(const d of [null,detail('wrong',[{kind:'llm_call'},{kind:'tool_call'}]),detail('selected',null),{}]){
    const e=f.setupEvidence(d,'selected');assert.equal(e.loaded,false);assert.equal(e.llm,false); assert.equal(e.tool,false);
  }
});
test('route observations are separate and ignore payload content and unrelated events',()=>{
  const f=fixture();assert.ok(f.setupEvidence);
  let e=f.setupEvidence(detail('selected',[{kind:'llm_blocked',payload_json:'{"kind":"tool_call"}'}]),'selected');
  assert.equal(e.loaded,true);assert.equal(e.llm,true);assert.equal(e.tool,false);
  e=f.setupEvidence(detail('selected',[{kind:'tool_call'},{kind:'approval'}]),'selected');
  assert.equal(e.llm,false);assert.equal(e.tool,true);
});
test('first loaded empty session offers guide once, preserves manual close, search misses do not reseat it',()=>{
  const f=fixture();f.state.viewSession='selected';f.state.loadedOnce=true;
  f.state.sessionsLoad='ready';f.state.activeSessionId='selected';f.state.sessionsActiveId='selected';
  f.state.sessions=[{session:{id:'selected'},events_count:0}];f.state.detailFresh=true;
  f.state.detail=detail('selected',[]);f.renderTimeline(true);assert.equal(f.get('setupGuide').open,true);
  f.get('setupGuide').open=false;f.renderTimeline(true);assert.equal(f.get('setupGuide').open,false);
  f.state.detail=detail('selected',[{seq:1,kind:'llm_call',decision:'allow',payload_json:'{}'}]);f.state.timelineQuery='other';f.renderTimeline(true);
  assert.equal(f.get('setupGuide').open,false);
  assert.match(f.get('setupEvidence').textContent,/LLM route event observed.*MCP tool route not yet evidenced/);
  assert.match(f.get('timelineEmpty').innerHTML,/No events match/);
});
test('selected session switch clears stale route evidence before next detail, not false ready',()=>{
  const f=fixture();f.state.viewSession='selected';f.state.loadedOnce=true;
  f.state.detail=detail('selected',[{seq:1,kind:'llm_call',decision:'allow',payload_json:'{}'},{seq:2,kind:'tool_call',decision:'allow',payload_json:'{}'}]);f.renderTimeline(true);
  assert.match(f.get('setupEvidence').textContent,/LLM route event observed.*MCP tool event observed/);
  f.state.viewSession='other';f.renderTimeline(true);
  assert.equal(f.get('setupEvidence').textContent,'No matching session data loaded. Connection is not verified.');
  assert.match(f.get('timelineEmpty').innerHTML,/Loading selected session/);assert.equal(f.calls.length,0);
});

test('copy uses only the fixed allowlisted command and no fetch or shell execution',async()=>{
  const f=fixture();
  assert.equal(f.get('copySetupCommand').disabled,false);
  f.get('copySetupCommand').fire('click');
  await new Promise(resolve=>setImmediate(resolve));
  assert.deepEqual(f.copied,['bbox wrap --port 0 --policy balanced --budget 5.00 -- opencode']);
  assert.equal(f.calls.length,0);
  f.get('setupHarness').value='manual';f.get('setupHarness').fire('change');
  assert.equal(f.get('copySetupCommand').disabled,true);
  assert.equal(f.get('copySetupCommand').textContent,'Command unavailable');
  f.get('copySetupCommand').fire('click');
  await new Promise(resolve=>setImmediate(resolve));
  assert.deepEqual(f.copied,['bbox wrap --port 0 --policy balanced --budget 5.00 -- opencode']);
  assert.equal(f.calls.length,0);
});

test('clipboard denial reports failure instead of success',async()=>{
  const nodes=new Map();
  const get=id=>{if(!nodes.has(id))nodes.set(id,new Element());return nodes.get(id);};
  const document={readyState:'loading',getElementById:get,addEventListener(){},querySelectorAll(){return [];}};
  const ctx={document,fetch(){throw Error('Network forbidden');},navigator:{clipboard:{async writeText(){throw Error('denied');}}}};
  vm.runInNewContext(exposed,ctx);
  get('setupHarness').value='opencode';ctx.setupTest.bind();
  get('copySetupCommand').fire('click');
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(get('copySetupCommand').textContent,'Copy failed — select the command');
  assert.equal(get('copySetupCommand').getAttribute('data-copied'),null);
});

test('progress states never claim recording before matching evidence',()=>{
  const f=fixture();
  assert.ok(f.setupProgressModel);
  let m=f.setupProgressModel(f.setupEvidence(null,'selected'),true);
  assert.equal(m.phase,'unverified');assert.equal(m.complete,false);
  assert.match(f.get('setupProgressDetail').textContent,/not a verified connection/i);
  m=f.setupProgressModel(f.setupEvidence(detail('selected',[]),'selected'),false);
  assert.equal(m.phase,'waiting');assert.equal(m.complete,false);
  m=f.setupProgressModel(f.setupEvidence(detail('selected',[{kind:'llm_call'}]),'selected'),false);
  assert.equal(m.phase,'llm');assert.equal(m.complete,false);
  assert.match(m.detail,/No provider success is inferred/i);
  m=f.setupProgressModel(f.setupEvidence(detail('selected',[{kind:'tool_blocked'}]),'selected'),false);
  assert.equal(m.phase,'tool');assert.equal(m.complete,false);
  m=f.setupProgressModel(f.setupEvidence(detail('selected',[{kind:'approval'}]),'selected'),false);
  assert.equal(m.phase,'other');assert.equal(m.complete,false);
  m=f.setupProgressModel(f.setupEvidence(detail('selected',[{kind:'llm_blocked'},{kind:'tool_call'}]),'selected'),false);
  assert.equal(m.phase,'complete');assert.equal(m.complete,true);
  assert.match(m.detail,/does not prove provider success/i);
});

test('rendered progress and evidence expose matching routes only',()=>{
  const f=fixture();f.state.viewSession='selected';f.state.loadedOnce=true;
  f.state.sessionsLoad='ready';f.state.activeSessionId='selected';f.state.sessionsActiveId='selected';
  f.state.sessions=[{session:{id:'selected'},events_count:2}];f.state.detailFresh=true;
  f.state.detail=detail('selected',[{seq:1,kind:'llm_call',decision:'allow',payload_json:'{}'},{seq:2,kind:'tool_call',decision:'allow',payload_json:'{}'}]);
  f.renderTimeline(true);
  assert.equal(f.get('setupProgress').textContent,'Recording verified for both routes');
  assert.match(f.get('setupEvidence').textContent,/LLM route event observed.*MCP tool event observed/);
  assert.match(f.get('setupProgressDetail').textContent,/does not prove provider success/i);
  assert.equal(f.calls.length,0);
});
