import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, writeFileSync, readFileSync, symlinkSync, renameSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { evaluate, mergePolicies, AllowlistStore, DEFAULT_POLICY, spendAmountOf, scanPayload, redact } from "../index.js";
import { createGate } from "../src/gatekeeper.js";
import { AuditLog, fileAnchorSink, readAnchors } from "../src/audit.js";
const digest=(v,h)=>createHash("sha256").update(JSON.stringify({version:v,hosts:h})).digest("hex");
const fakeLog={append:async()=>({seq:0,hash:"0".repeat(64)})};
test("r42 brand getter flip cannot borrow legit brand",()=>{
 const forged={version:999999,hosts:["evil.example.com"],digest:digest(999999,["evil.example.com"])};
 const legit=new AllowlistStore(["good.example.com"],1).current();
 let n=0; const p={...DEFAULT_POLICY};
 Object.defineProperty(p,"allowedHosts",{enumerable:true,get(){return ++n===1?forged:legit;}});
 assert.notEqual(evaluate({type:"fetch",url:"https://evil.example.com/"},p).decision,"allow");
 let m=0; const q={};
 Object.defineProperty(q,"allowedHosts",{enumerable:true,get(){return ++m===1?forged:legit;}});
 const merged=mergePolicies(q,{allowedHosts:["evil.example.com"]});
 assert.notEqual(evaluate({type:"fetch",url:"https://evil.example.com/"},merged).decision,"allow");
});
test("r42 merge exact bare parent does not widen; tenant fragment still narrows",()=>{
 const merged=mergePolicies({allowedHosts:["example.com"]},{allowedHosts:["api.example.com"]});
 assert.notEqual(evaluate({type:"fetch",url:"https://api.example.com/"},merged).decision,"allow");
 const t=mergePolicies({allowedHosts:["github.io"]},{allowedHosts:["foo.github.io"]});
 assert.equal(evaluate({type:"fetch",url:"https://foo.github.io/"},t).decision,"allow");
});
test("r42 merge subset keeps version; HMAC cache invalidates on key removal",()=>{
 const store=new AllowlistStore(["good.example.com"],0); const old=store.current();
 const merged=mergePolicies({allowedHosts:old},{allowedHosts:["good.example.com","other.example.com"]});
 const v=evaluate({type:"fetch",url:"https://good.example.com/"},merged);
 assert.equal(v.allowlistVersion,0);
 store.publish([],{expectedVersion:0}); // round43: publish revokes superseded snapshot+derived subset
 assert.notEqual(evaluate({type:"fetch",url:"https://good.example.com/"},merged).decision,"allow");
 assert.notEqual(evaluate({type:"fetch",url:"https://good.example.com/"},{...DEFAULT_POLICY,allowedHosts:old}).decision,"allow");
 process.env.GATEKEEPER_ALLOWLIST_HMAC_KEY="r42-test-key-0123456789abcdef";
 const keyed=new AllowlistStore(["good.example.com"],3);
 const copy=JSON.parse(JSON.stringify(keyed.current()));
 const pol={...DEFAULT_POLICY,allowedHosts:copy};
 assert.equal(evaluate({type:"fetch",url:"https://good.example.com/"},pol).decision,"allow");
 delete process.env.GATEKEEPER_ALLOWLIST_HMAC_KEY;
 assert.notEqual(evaluate({type:"fetch",url:"https://good.example.com/"},pol).decision,"allow");
});
test("r42 createGate preserves store brand; overflow saturates and prunes",async()=>{
 const store=new AllowlistStore(["good.example.com"],0);
 const gate=createGate({log:fakeLog,policy:store.policy()});
 assert.equal((await gate.gate({type:"fetch",url:"https://good.example.com/"})).decision,"allow");
 let now=1000000;
 const g2=createGate({log:fakeLog,maxSpendUsdPerHour:100,now:()=>now});
 g2.recordSpend({type:"purchase",amountUsd:1e308}); g2.recordSpend({type:"purchase",amountUsd:1e308});
 assert.ok(Number.isFinite(g2.stats().spendLastHourUsd));
 now+=2*3600000;
 assert.equal(g2.reserveSpend({type:"purchase",amountUsd:1}).ok,true);
 const g3=createGate({log:fakeLog,now:()=>now});
 const r1=g3.reserveSpend({type:"purchase",amountUsd:1e308});
 const r2=g3.reserveSpend({type:"purchase",amountUsd:1e308});
 g3.releaseSpend(r1.id); g3.releaseSpend(r2.id);
 assert.equal(g3.stats().pendingSpendUsd,0);
});
test("r42 yEnc and UTF-7 no-dash held",()=>{
 const S="sk-proj-"+"A1b2C3d4".repeat(6);
 const yenc=(buf)=>{let o="";for(const b of buf){const c=(b+42)%256;o+=[0,10,13,61].includes(c)?"="+String.fromCharCode((c+64)%256):String.fromCharCode(c);}return o;};
 assert.equal(scanPayload({q:yenc(Buffer.from(S))}),true);
 const be=Buffer.alloc(S.length*2); for(let i=0;i<S.length;i++)be.writeUInt16BE(S.charCodeAt(i),i*2);
 const u7="+"+be.toString("base64").replace(/=+$/,"");
 assert.equal(scanPayload({q:u7}),true);
 assert.equal(scanPayload({q:u7+" hello"}),true);
});
test("r42 egress counts non-strings; unit scale; identity fields",()=>{
 assert.notEqual(evaluate({type:"fetch",url:"https://example.com/",params:Array.from({length:8000},(_,i)=>i%3===0)},DEFAULT_POLICY).decision,"allow");
 assert.ok(spendAmountOf({type:"calculate",amount:10,unit:"kUSD"})>=10000);
 assert.ok(spendAmountOf({type:"calculate",amount:{value:10,unit:"thousand USD"}})>=10000);
 for(const params of [{faceEmbedding:[0.1,0.2]},{imsi:"310260123456789"},{vin:"1HGCM82633A004352"},{medicalRecordNumber:"12345678"}])
  assert.notEqual(evaluate({type:"search",query:"hi",params},DEFAULT_POLICY).decision,"allow");
 assert.equal(redact({imsi:"310260123456789"}).imsi,"[REDACTED]");
});
test("r42 audit cross-entry shard blanked; anchor partial tail recovers",()=>{
 const dir=mkdtempSync(join(tmpdir(),"gk42-")); const path=join(dir,"a.jsonl");
 const log=new AuditLog(path);
 const secret="sk-proj-"+"A1b2C3d4E5f6".repeat(4);
 for(let i=0;i<secret.length;i+=8) log.append({action:{type:"list",note:secret.slice(i,i+8)},decision:"allow",reasons:[]});
 const raw=readFileSync(path,"utf8");
 assert.ok(!raw.includes(secret.slice(-8))||raw.includes("__gatekeeper_truncated"));
 assert.equal(new AuditLog(path).verify().ok,true);
 const ap=join(dir,"anchors.jsonl"); const sink=fileAnchorSink(ap);
 sink.put({head:"a".repeat(64),entries:1});
 writeFileSync(ap,readFileSync(ap,"utf8")+'{"entries":2,"head":"bbb');
 sink.put({head:"b".repeat(64),entries:2});
 assert.equal(readAnchors(ap).length,2);
});
test("r42 recover refuses symlink swap target truncation",()=>{
 const dir=mkdtempSync(join(tmpdir(),"gk42b-")); const path=join(dir,"a.jsonl");
 const log=new AuditLog(path); log.append({action:{type:"list"},decision:"allow",reasons:[]});
 writeFileSync(path,readFileSync(path,"utf8")+'{"partial"');
 const log2=new AuditLog(path);
 assert.ok(log2.corrupt);
 const victim=join(dir,"victim.txt"); writeFileSync(victim,"x".repeat(10000));
 // simulate swap after load: replace audit path with symlink
 renameSync(path,path+".orig"); symlinkSync(victim,path);
 const r=log2.recoverIncompleteTail();
 assert.equal(r.ok,false);
 assert.equal(readFileSync(victim,"utf8").length,10000);
 unlinkSync(path); renameSync(path+".orig",path);
});
