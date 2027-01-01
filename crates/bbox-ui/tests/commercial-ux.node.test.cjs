// SPDX-License-Identifier: Apache-2.0
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const assets = path.join(__dirname, '../assets');
const source = fs.readFileSync(path.join(assets, 'app.js'), 'utf8');
const html = fs.readFileSync(path.join(assets, 'index.html'), 'utf8');
class El {
  constructor(attrs={}) { this.attrs=attrs; this.listeners={}; this.innerHTML=''; this.textContent=''; this.focused=false; this.value=''; this.disabled=false; const cls=new Set(); this.classList={add:x=>cls.add(x),remove:x=>cls.delete(x),toggle:(x,f)=>f?cls.add(x):cls.delete(x),contains:x=>cls.has(x)}; }
  addEventListener(n,f){this.listeners[n]=f;} getAttribute(n){return this.attrs[n]??null;} setAttribute(n,v){this.attrs[n]=String(v);} removeAttribute(n){delete this.attrs[n];} focus(){this.focused=true; document.activeElement=this;}
}
let document;
test('session rerender restores focus to the replacement button', () => {
  const nodes=new Map(); const get=id=>nodes.get(id)||nodes.set(id,new El()).get(id);
  const list=get('sessionsList'); const replacements=[];
  let generation=0;
  list.querySelector = selector => {
    const id = selector.match(/data-session-id="([^"]+)"/)?.[1];
    if (!id) return null;
    const button = new El({'data-session-id':id});
    replacements.push(button);
    return button;
  };
  document={readyState:'loading',getElementById:get,addEventListener(){},querySelectorAll(){return[]},activeElement:null};
  const marker='  if (document.readyState === \'loading\')';
  const exposed=source.replace(marker,'  globalThis.sessionFocusTest={state,renderSessions};\n'+marker);
  vm.runInNewContext(exposed,{document,fetch(){throw new Error('no network')},console});
  // Call through the vm context so the test exercises the real browser bundle.
  const ctx={document,fetch(){throw new Error('no network')}};
  vm.runInNewContext(exposed,ctx);
  const api=ctx.sessionFocusTest;
  api.state.sessionsLoad='ready';
  api.state.sessions=[{session:{id:'s_one',status:'running'},events_count:1}];
  api.state.viewSession='s_one';
  const old=new El({'data-session-id':'s_one'}); document.activeElement=old;
  api.state.restoreSessionFocusId='s_one';
  api.renderSessions();
  assert.equal(replacements.length,1);
  assert.equal(document.activeElement,replacements[0]);
  assert.equal(replacements[0].focused,true);
});
test('onboarding and recovery guidance stay explicit and non-authorizing', () => {
  assert.match(html,/Nothing here starts an agent/);
  assert.match(html,/Approval is one-time/);
  assert.match(html,/Preview is not a rollback/);
  assert.match(html,/writes JSON locally; it does not upload evidence or start an agent/);
  assert.match(html,/Expired or conflicted decisions stay fail-closed/);
});
