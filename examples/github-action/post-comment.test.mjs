import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createHash} from 'node:crypto';
import {mkdtempSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
const sha=s=>createHash('sha256').update(s).digest('hex');
const script=process.env.BBOX_TEST_SCRIPT ? resolve(process.env.BBOX_TEST_SCRIPT) : fileURLToPath(new URL('./post-comment.mjs', import.meta.url));
function fixture(eventsDigest) {
 const prev_hash='0'.repeat(64), seq=1, ts_ms=1700000000000, kind='test', payload_json='{}';
 const event_hash=sha(`${prev_hash}${seq}${ts_ms}${kind}${payload_json}`);
 const event={seq,ts_ms,kind,prev_hash,event_hash,payload_json};
 const body={schema:'blackbox.session.v1',session:{id:'offline-test'},chain:{valid:true,events:1,head_hash:event_hash},events_count:1};
 const digest_basis=JSON.stringify(body);
 return {...body,digest_basis,digest:sha(digest_basis),events:[event],events_digest:eventsDigest??sha(`${seq}|${ts_ms}|${kind}|${prev_hash}|${event_hash}|${payload_json}\n`)};
}
function run(d,extra=[]) {
 const dir=mkdtempSync(join(tmpdir(),'bbox-attestation-'));
 try{
 const input=join(dir,'export.json'), output=join(dir,'attest.json');
 writeFileSync(input,JSON.stringify(d));
 const p=spawnSync(process.execPath,[script,'--export',input,'--attestation-out',output,'--no-comment',...extra],{cwd:dir,env:{},encoding:'utf8',timeout:5000});
 return {status:p.status,stdout:p.stdout,stderr:p.stderr,attest:JSON.parse(readFileSync(output,'utf8'))};
 }finally{rmSync(dir,{recursive:true,force:true});}
}
test('valid event digest attestation succeeds',()=>{const r=run(fixture());assert.equal(r.status,0);assert.equal(r.attest.chain_valid,true);assert.equal(r.attest.chain_verified,true);});
test('mismatched events_digest fails closed and reports INVALID',()=>{const r=run(fixture('f'.repeat(64)));assert.equal(r.status,1);assert.equal(r.attest.chain_valid,false);assert.equal(r.attest.chain_verified,false);assert.equal(r.attest.chain_error,'events_digest mismatch');assert.match(r.stdout,/INVALID/);});
test('explicit no-fail override cannot turn integrity failure into valid attestation',()=>{const r=run(fixture('f'.repeat(64)),['--no-fail-on-invalid-chain']);assert.equal(r.status,0);assert.equal(r.attest.chain_valid,false);assert.equal(r.attest.chain_verified,false);assert.match(r.stdout,/INVALID/);});

for (const [label, malformed] of [['null', null], ['string', 'synthetic-private-marker'], ['array', ['synthetic-private-marker']]]) {
  const d=fixture(); d.events=[malformed];
  test(`malformed ${label} event produces deterministic INVALID receipt`,()=>{
    const r=run(d);assert.equal(r.status,1);assert.equal(r.attest.chain_valid,false);assert.equal(r.attest.chain_verified,false);assert.equal(r.attest.chain_error,'event 0 is not an object');assert.equal(r.attest.events_digest,null);assert.match(r.stdout,/INVALID/);assert.doesNotMatch(r.stdout+r.stderr+JSON.stringify(r.attest),/synthetic-private-marker/);assert.doesNotMatch(r.stderr,/TypeError|Cannot read properties/);
  });
}
test('malformed null event under explicit no-fail still emits INVALID receipt',()=>{
 const d=fixture();d.events=[null];const r=run(d,['--no-fail-on-invalid-chain']);assert.equal(r.status,0);assert.equal(r.attest.chain_valid,false);assert.equal(r.attest.chain_verified,false);assert.equal(r.attest.chain_error,'event 0 is not an object');assert.match(r.stdout,/INVALID/);
});

function recordFixture(overrides = {}) {
  const d=fixture();
  const e={...d.events[0],...overrides};
  // Build a self-consistent fixture where coercible malformed types would
  // previously pass. No real event data is used.
  const seq=String(e.seq), ts=String(e.ts_ms), kind=String(e.kind??''), payload=typeof e.payload_json==='string'?e.payload_json:'';
  e.event_hash=sha(`${e.prev_hash}${seq}${ts}${kind}${payload}`);
  d.events=[e];d.chain.head_hash=e.event_hash;
  const body={schema:d.schema,session:d.session,chain:d.chain,events_count:d.events_count};
  d.digest_basis=JSON.stringify(body);d.digest=sha(d.digest_basis);
  d.events_digest=sha(`${e.seq}|${e.ts_ms}|${e.kind}|${e.prev_hash}|${e.event_hash}|${e.payload_json}\n`);
  return d;
}
function assertInvalidFields(d,extra=[],expectedStatus=1){
  const r=run(d,extra);
  assert.equal(r.status,expectedStatus);
  assert.equal(r.attest.chain_valid,false);
  assert.equal(r.attest.chain_verified,false);
  assert.equal(r.attest.chain_error,'event 0 has invalid ledger fields');
  assert.equal(r.attest.events_digest,null);
  assert.match(r.stdout,/INVALID/);
  assert.doesNotMatch(r.stdout+r.stderr+JSON.stringify(r.attest),/synthetic-private-marker|TypeError|Cannot convert object/);
}
test('exact canonical positive sequence and signed timestamp remain verifiable',()=>{
  // The Rust API accepts signed i64 timestamps; negative is not invalid solely by sign.
  const r=run(recordFixture({seq:42,ts_ms:-123,kind:'test',payload_json:'null'}));
  assert.equal(r.status,0);assert.equal(r.attest.chain_valid,true);assert.equal(r.attest.chain_verified,true);
});
test('canonical maximum JavaScript safe integer sequence verifies',()=>{
  const r=run(recordFixture({seq:Number.MAX_SAFE_INTEGER,ts_ms:Number.MIN_SAFE_INTEGER}));
  assert.equal(r.status,0);assert.equal(r.attest.chain_verified,true);
});
test('noninteger or unsafe sequence fails even with consistent event and export digests',()=>{
  for(const seq of ['not-an-integer','1',0,-1,1.5,Number.MAX_SAFE_INTEGER+1])assertInvalidFields(recordFixture({seq}));
});
test('structured sequence coercion cannot crash attestation',()=>{
  const d=fixture();d.events[0].seq={toString:null,marker:'synthetic-private-marker'};
  assertInvalidFields(d);assertInvalidFields(d,['--no-fail-on-invalid-chain'],0);
});
test('malformed timestamp or non-string kind/payload fail before coercion or hash',()=>{
  for(const change of [{ts_ms:'1700000000000'},{ts_ms:1.5},{ts_ms:Number.MAX_SAFE_INTEGER+1},{ts_ms:null},{kind:{marker:'synthetic-private-marker'}},{kind:null},{payload_json:{marker:'synthetic-private-marker'}},{payload_json:null}])assertInvalidFields(recordFixture(change));
});
test('invalid or structured chain hashes fail before hashing and emit no raw values',()=>{
  for(const [field,value] of [['prev_hash',{marker:'synthetic-private-marker'}],['event_hash',{marker:'synthetic-private-marker'}],['prev_hash','F'.repeat(64)],['event_hash','F'.repeat(64)],['prev_hash','0'.repeat(63)],['event_hash','x'.repeat(64)]]){
    const d=fixture();d.events[0][field]=value;assertInvalidFields(d);
  }
});
