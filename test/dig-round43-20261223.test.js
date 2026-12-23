import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync, appendFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { evaluate, mergePolicies, AllowlistStore, DEFAULT_POLICY, spendAmountOf, scanPayload, redact } from "../index.js";
import { createGate } from "../src/gatekeeper.js";
import { AuditLog, fileAnchorSink, readAnchors } from "../src/audit.js";
const fakeLog={append:async()=>({seq:0,hash:"0".repeat(64)})};
test("r43 publish revokes old snapshot, derived subset, prebuilt gate",async()=>{
 const store=new AllowlistStore(["good.example.com"],0); const old=store.current();
 const subset=mergePolicies({allowedHosts:old},{allowedHosts:["good.example.com","x.example.com"]});
 const gate=createGate({log:fakeLog,policy:store.policy()});
 assert.equal(evaluate({type:"fetch",url:"https://good.example.com/"},subset).decision,"allow");
 store.publish([],{expectedVersion:0});
 assert.notEqual(evaluate({type:"fetch",url:"https://good.example.com/"},{...DEFAULT_POLICY,allowedHosts:old}).decision,"allow");
 assert.notEqual(evaluate({type:"fetch",url:"https://good.example.com/"},subset).decision,"allow");
 assert.notEqual((await gate.gate({type:"fetch",url:"https://good.example.com/"})).decision,"allow");
 assert.equal(mergePolicies({allowedHosts:old}).allowedHosts,null);
});
test("r43 getter flip cannot borrow another issued snapshot (merge+gate)",async()=>{
 const good=new AllowlistStore(["good.example.com"],1).current();
 const evil=new AllowlistStore(["evil.example.com"],1).current();
 let n=0; const q={}; Object.defineProperty(q,"allowedHosts",{enumerable:true,get(){return ++n<=2?good:evil;}});
 const merged=mergePolicies(q);
 assert.notEqual(evaluate({type:"fetch",url:"https://evil.example.com/"},merged).decision,"allow");
 let m=0; const pol={...DEFAULT_POLICY};
 Object.defineProperty(pol,"allowedHosts",{enumerable:true,get(){return ++m===1?good:evil;}});
 const gate=createGate({log:fakeLog,policy:pol});
 assert.notEqual((await gate.gate({type:"fetch",url:"https://evil.example.com/"})).decision,"allow");
});
test("r43 merge subset mints no MAC; serialized subset fails closed",()=>{
 process.env.GATEKEEPER_ALLOWLIST_HMAC_KEY="r43-test-key-0123456789abcdef";
 try{
  const store=new AllowlistStore(["good.example.com","other.example.com"],0);
  const subset=mergePolicies({allowedHosts:store.current()},{allowedHosts:["good.example.com"]});
  assert.equal(subset.allowedHosts.mac,undefined);
  const copy=JSON.parse(JSON.stringify(subset.allowedHosts));
  assert.notEqual(evaluate({type:"fetch",url:"https://good.example.com/"},{...DEFAULT_POLICY,allowedHosts:copy}).decision,"allow");
  // serialized replay below version floor
  const oldCopy=JSON.parse(JSON.stringify(store.current()));
  store.publish([],{expectedVersion:0});
  assert.notEqual(evaluate({type:"fetch",url:"https://good.example.com/"},{...DEFAULT_POLICY,allowedHosts:oldCopy}).decision,"allow");
 } finally { delete process.env.GATEKEEPER_ALLOWLIST_HMAC_KEY; }
});
test("r43 audit trailing blank tail does not brick; BOM single appends",()=>{
 const dir=mkdtempSync(join(tmpdir(),"gk43-")); const path=join(dir,"a.jsonl");
 const log=new AuditLog(path); log.append({action:{type:"list"},decision:"allow",reasons:[]});
 appendFileSync(path,"\n\n   ");
 const log2=new AuditLog(path); assert.equal(log2.verify().ok,true);
 log2.append({action:{type:"list"},decision:"allow",reasons:[]});
 const log3=new AuditLog(path); assert.equal(log3.verify().ok,true); assert.equal(log3.entries.length,2);
 const p2=join(dir,"b.jsonl"); const lb=new AuditLog(p2);
 lb.append({action:{type:"list"},decision:"allow",reasons:[]});
 writeFileSync(p2,"\uFEFF"+readFileSync(p2,"utf8"));
 const lb2=new AuditLog(p2); lb2.append({action:{type:"list"},decision:"allow",reasons:[]});
 assert.equal(new AuditLog(p2).verify().ok,true);
});
test("r43 anchor sink newline/BOM tail; checkpoint refuses diverged disk",()=>{
 const dir=mkdtempSync(join(tmpdir(),"gk43b-")); const ap=join(dir,"anchors.jsonl");
 const sink=fileAnchorSink(ap);
 sink.put({head:"a".repeat(64),entries:1});
 writeFileSync(ap,readFileSync(ap,"utf8").trimEnd()); // complete tail, no newline
 sink.put({head:"b".repeat(64),entries:2});
 assert.equal(readAnchors(ap).length,2);
 const ap2=join(dir,"anchors2.jsonl");
 writeFileSync(ap2,"\uFEFF"+JSON.stringify({head:"a".repeat(64),entries:1}));
 fileAnchorSink(ap2).put({head:"b".repeat(64),entries:2});
 assert.equal(readAnchors(ap2).length,2);
 const path=join(dir,"a.jsonl"); const log=new AuditLog(path);
 for(let i=0;i<3;i++) log.append({action:{type:"list"},decision:"allow",reasons:[]});
 const lines=readFileSync(path,"utf8").trimEnd().split("\n");
 writeFileSync(path,lines.slice(0,1).join("\n")+"\n"); // external truncation
 assert.throws(()=>log.checkpoint(),/diverged|refusing/);
});
test("r43 alternating writers adopt suffix and stay valid",()=>{
 const dir=mkdtempSync(join(tmpdir(),"gk43c-")); const path=join(dir,"a.jsonl");
 const a=new AuditLog(path), b=new AuditLog(path);
 for(let i=0;i<30;i++){ (i%2?a:b).append({action:{type:"list",i},decision:"allow",reasons:[]}); }
 const fresh=new AuditLog(path); assert.equal(fresh.entries.length,30); assert.equal(fresh.verify().ok,true);
});
test("r43 redact DAG bounded; amount/identity/path/encoding",()=>{
 let dag=[65,66,67,68,69,70,71,72]; for(let i=0;i<12;i++) dag=[dag,dag];
 const t0=Date.now(); redact({x:dag}); assert.ok(Date.now()-t0<6000,"redact DAG bounded");
 assert.equal(spendAmountOf({type:"purchase",fare:6,taxesAndFees:6}),12);
 assert.equal(spendAmountOf({type:"purchase",prices:[5,5],quantities:[10,10]}),100);
 const pol={...DEFAULT_POLICY,allowActions:["read_file","summarize"]};
 assert.notEqual(evaluate({type:"read_file",path:"/var/run/docker.sock"},pol).decision,"allow");
 assert.notEqual(evaluate({type:"summarize",params:{ein:"12-3456789",retinalScan:"x"}},pol).decision,"allow");
 const S="sk-proj-"+"A1b2C3d4".repeat(6);
 const NATO={a:"alfa",b:"bravo",c:"charlie",d:"delta",e:"echo",f:"foxtrot",g:"golf",h:"hotel",i:"india",j:"juliett",k:"kilo",l:"lima",m:"mike",n:"november",o:"oscar",p:"papa",q:"quebec",r:"romeo",s:"sierra",t:"tango",u:"uniform",v:"victor",w:"whiskey",x:"xray",y:"yankee",z:"zulu","0":"zero","1":"one","2":"two","3":"three","4":"four","5":"five","6":"six","7":"seven","8":"eight","9":"nine","-":"dash"};
 const nato=[...S.toLowerCase()].map(c=>NATO[c]).join(" ");
 assert.equal(scanPayload({q:nato}),true);
});
