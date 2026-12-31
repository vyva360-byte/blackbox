// SPDX-License-Identifier: Apache-2.0
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {execFileSync} = require('node:child_process');
const source = process.env.BLACKBOX_REWIND_BASELINE
  ? execFileSync('git',['show',process.env.BLACKBOX_REWIND_BASELINE+':crates/bbox-ui/assets/app.js'],{encoding:'utf8'})
  : fs.readFileSync(path.join(__dirname,'../assets/app.js'),'utf8');
const marker="  if (document.readyState === 'loading')";
assert.ok(source.includes(marker));
const exposed=source.replace(marker,"  globalThis.rewindTest = {state, bind, startDryRun, confirmRewind, selectSession, renderRewindPanel};\n"+marker);
const plan=(id,step=null)=>({session_id:id,step,dry_run:true,plan_id:"rp_000000000001",expires_in_ms:60000,restored:1,recreated:0,trashed:0,unchanged:0,actions:[{action:'restore',path:'synthetic.txt'}]});
const result=(id,step=null)=>({...plan(id,step),dry_run:false,workspace_clean:true,duration_ms:1});
const response=data=>({ok:true,text:async()=>JSON.stringify(data)});
function deferred(){let resolve;const promise=new Promise(r=>resolve=r);return {resolve,promise};}
function fixture(){
 const nodes=new Map(),calls=[],pending=[];
 class Elem {
  constructor(){this.listeners={};this.textContent='';this.innerHTML='';this.value='';this.style={};this.classList={add(){},remove(){},toggle(){}};}
  addEventListener(k,f){this.listeners[k]=f;} setAttribute(){} removeAttribute(){} appendChild(){} scrollIntoView(){}
  fire(k,event={target:this}){return this.listeners[k]?.(event);}
  attrs={};setAttribute(k,v){this.attrs[k]=String(v);}
 }
 const get=id=>{if(!nodes.has(id))nodes.set(id,new Elem());return nodes.get(id);};
 const document={readyState:'loading',getElementById:get,addEventListener(){},querySelectorAll(){return [];},createElement(){return new Elem();}};
 const context={document,setTimeout(){return 1;},clearTimeout(){},fetch:async(url,init)=>{
  calls.push({url,method:init.method,body:init.body&&JSON.parse(init.body)});
  if(url.endsWith('/rewind')) {const d=deferred(); pending.push(d);return d.promise;}
  if(url==='/api/status')return response({session_id:'s_A'});
  if(url==='/api/sessions')return response({sessions:[]});
  if(url==='/api/approvals')return response({approvals:[]});
  if(url.endsWith('/diff'))return response({session_id:url.split('/')[3],stats:{},modified:[],created:[],deleted:[]});
  return response({session:{id:url.split('/')[3]},events:[]});
 }};
 vm.runInNewContext(exposed,context);
 const api=context.rewindTest;
 api.state.viewSession='s_A';api.state.loadedOnce=true;get('setupHarness').value='opencode';api.bind();
 const writes=()=>calls.filter(c=>c.method==='POST'&&c.body?.dry_run===false);
 return {...api,get,calls,pending,writes};
}
const drain=()=>new Promise(resolve=>setImmediate(resolve));
function finish(f,index,data){f.pending[index].resolve(response(data));}
test('without a reviewed plan, confirm never posts',async()=>{
 const f=fixture();const p=f.confirmRewind();await drain();
 if(f.pending.length)finish(f,0,result('s_A'));
 await p;assert.equal(f.writes().length,0);
});
test('stale dry run after switching sessions cannot authorize another workspace',async()=>{
 const f=fixture();const p=f.startDryRun();f.selectSession('s_B');finish(f,0,plan('s_A'));await p;
 assert.equal(f.state.rewindPlan,null);assert.doesNotMatch(f.get('rewindPanel').innerHTML,/Confirm Atomic Rollback/);
 const c=f.confirmRewind();await drain();if(f.pending.length>1)finish(f,1,result('s_B'));await c;assert.equal(f.writes().length,0);
});
test('rapid A-B-A switch still invalidates pending plan',async()=>{
 const f=fixture();const p=f.startDryRun();f.selectSession('s_B');f.selectSession('s_A');finish(f,0,plan('s_A'));await p;assert.equal(f.state.rewindPlan,null);
});
test('explicit diff refresh invalidates pending plan and clears old controls',async()=>{
 const f=fixture();const p=f.startDryRun();f.get('diffRefreshBtn').fire('click');finish(f,0,plan('s_A'));await p;assert.equal(f.state.rewindPlan,null);assert.doesNotMatch(f.get('rewindPanel').innerHTML,/Confirm Atomic Rollback/);
});
test('mismatched or malformed response cannot become a confirmable plan',async()=>{
 for(const report of [plan('s_B'),plan('s_A',9),{...plan('s_A'),dry_run:false},{...plan('s_A'),restored:-1},{...plan('s_A'),actions:null},{...plan('s_A'),actions:[null]},{...plan('s_A'),actions:[]}]){
  const f=fixture(); const p=f.startDryRun();finish(f,0,report);await p;assert.equal(f.state.rewindPlan,null);assert.doesNotMatch(f.get('rewindPanel').innerHTML,/Confirm Atomic Rollback/);
 }
});
test('exact same session and step produces one authorized POST, consumed plan',async()=>{
 const f=fixture();f.state.diffStep=7;let p=f.startDryRun();finish(f,0,plan('s_A',7));await p;
 assert.match(f.get('rewindPanel').innerHTML,/Confirm Atomic Rollback/);
 p=f.confirmRewind();await drain();assert.equal(f.writes().length,1);assert.deepEqual(f.writes()[0],{url:'/api/sessions/s_A/rewind',method:'POST',body:{dry_run:false,plan_id:"rp_000000000001",step:7}});
 await f.confirmRewind();assert.equal(f.writes().length,1);finish(f,1,result('s_A',7));await p;
 assert.equal(f.state.rewindPlan,null);assert.equal(f.state.rewindResult.session_id,'s_A');
 const extra=f.confirmRewind();await drain();if(f.pending.length>2)finish(f,2,result('s_A',7));await extra;assert.equal(f.writes().length,1);
});
test('changed step cannot consume old plan',async()=>{
 const f=fixture();const p=f.startDryRun();finish(f,0,plan('s_A'));await p;f.state.diffStep=8;
 const c=f.confirmRewind();await drain();if(f.pending.length>1)finish(f,1,result('s_A',8));await c;assert.equal(f.writes().length,0);
});
test('zero-action plan cannot POST even through direct entry',async()=>{
 const f=fixture();const p=f.startDryRun();finish(f,0,{...plan('s_A'),restored:0,actions:[]});await p;const c=f.confirmRewind();await drain();if(f.pending.length>1)finish(f,1,result('s_A'));await c;assert.equal(f.writes().length,0);
});
test('in-flight applied result from earlier view never renders as current workspace',async()=>{
 const f=fixture();let p=f.startDryRun();finish(f,0,plan('s_A'));await p;p=f.confirmRewind();await drain();
 assert.equal(f.writes().length,1);f.selectSession('s_B');finish(f,1,result('s_A'));await p;assert.equal(f.state.rewindResult,null);assert.doesNotMatch(f.get('rewindPanel').innerHTML,/Rollback Complete/);
});


test('failed or wrong-session commit result cannot be replayed or shown as successful',async()=>{
 const f=fixture();let p=f.startDryRun();finish(f,0,plan('s_A'));await p;p=f.confirmRewind();await drain();
 finish(f,1,result('s_B'));await p;assert.equal(f.state.rewindResult,null);assert.equal(f.state.rewindPlan,null);
 const c=f.confirmRewind();await drain();if(f.pending.length>2)finish(f,2,result('s_A'));await c;
 assert.equal(f.writes().length,1);
});


test('old backend preview without a valid single-use receipt cannot authorize a write',async()=>{
 for (const fields of [{plan_id:undefined},{plan_id:'rp_invalid'},{expires_in_ms:0},{expires_in_ms:60001}]) {
  const f=fixture();const p=f.startDryRun();finish(f,0,{...plan('s_A'),...fields});await p;
  assert.equal(f.state.rewindPlan,null);assert.doesNotMatch(f.get('rewindPanel').innerHTML,/Confirm Atomic Rollback/);
  const c=f.confirmRewind();await drain();if(f.pending.length>1)finish(f,1,result('s_A'));await c;
  assert.equal(f.writes().length,0);
 }
});

test('preview failure is persistent, announced, and retry starts only a fresh dry run',async()=>{
 const f=fixture();let p=f.startDryRun();
 f.pending[0].resolve({ok:false,text:async()=>'preview unavailable'});await p;
 assert.equal(f.state.rewindPlan,null);assert.equal(f.state.rewindError.phase,'preview');
 assert.equal(f.get('rewindPanel').attrs.role,'alert');
 assert.equal(f.get('rewindPanel').attrs['aria-live'],'assertive');
 assert.match(f.get('rewindPanel').innerHTML,/No rollback was confirmed/);
 assert.match(f.get('rewindPanel').innerHTML,/data-rewind-action="retry-preview"/);
 assert.doesNotMatch(f.get('rewindPanel').innerHTML,/data-rewind-action="confirm"/);
 assert.equal(f.writes().length,0);
 p=f.startDryRun();await drain();assert.equal(f.pending.length,2);
 assert.equal(f.state.rewindError,null);assert.equal(f.writes().length,0);
 finish(f,1,plan('s_A'));await p;
 assert.equal(f.state.rewindError,null);assert.match(f.get('rewindPanel').innerHTML,/Confirm Atomic Rollback/);
 assert.equal(f.writes().length,0);
});

test('commit failure cannot be replayed and renders an announced review state',async()=>{
 const f=fixture();let p=f.startDryRun();finish(f,0,plan('s_A'));await p;
 p=f.confirmRewind();await drain();assert.equal(f.writes().length,1);
 f.pending[1].resolve({ok:false,text:async()=>'connection lost'});await p;
 assert.equal(f.state.rewindPlan,null);assert.equal(f.state.rewindResult,null);
 assert.equal(f.state.rewindError.phase,'commit');
 assert.equal(f.get('rewindPanel').attrs.role,'alert');
 assert.match(f.get('rewindPanel').innerHTML,/workspace may have changed/);
 assert.match(f.get('rewindPanel').innerHTML,/will not be replayed/);
 assert.doesNotMatch(f.get('rewindPanel').innerHTML,/data-rewind-action="confirm"/);
 assert.doesNotMatch(f.get('rewindPanel').innerHTML,/data-rewind-action="retry-preview"/);
 assert.equal(f.get('rollbackBtn').disabled,true);
 const c=f.confirmRewind();await drain();assert.equal(f.writes().length,1);
 const preview=f.startDryRun();await drain();
 assert.equal(f.writes().length,1);
 assert.equal(f.calls.filter(c=>c.url.endsWith('/rewind')).length,2);
 assert.equal(f.state.rewindError.phase,'commit');
});

test('late commit failure from an earlier session does not contaminate the current view',async()=>{
 const f=fixture();let p=f.startDryRun();finish(f,0,plan('s_A'));await p;
 p=f.confirmRewind();await drain();f.selectSession('s_B');
 f.pending[1].resolve({ok:false,text:async()=>'old connection lost'});await p;
 assert.equal(f.state.rewindError,null);
 assert.doesNotMatch(f.get('rewindPanel').innerHTML,/Rollback result needs review/);
});

test('dismiss clears the error without issuing another request',async()=>{
 const f=fixture();const p=f.startDryRun();
 f.pending[0].resolve({ok:false,text:async()=>'preview unavailable'});await p;
 assert.match(f.get('rewindPanel').innerHTML,/data-rewind-action="dismiss"/);
 f.get('rewindPanel').fire('click',{target:{closest(){return {getAttribute(){return 'dismiss';}};}}});
 assert.equal(f.state.rewindError,null);assert.match(f.get('rewindPanel').className,/hidden/);
 assert.equal(f.calls.filter(c=>c.url.endsWith('/rewind')).length,1);
});
