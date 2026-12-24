import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, redact, scanPayload, spendAmountOf, mergePolicies, isPrivateHost, checkResolvedAddresses, DEFAULT_POLICY, AuditLog, ApprovalStore, createGate } from "../index.js";
const P50 = { ...DEFAULT_POLICY, maxAutoAmountUsd: 50, allowedHosts: ["example.com"] };
const hold = (a, p) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a));
const allow = (a, p) => assert.equal(evaluate(a, p).decision, "allow", JSON.stringify(a));

test("r47 A amount units/scale/percent/multipliers", () => {
  for (const x of [{bitcoin:1},{ethereum:1},{ether:0.1},{solana:1},{shannon:1},{cardano:100},{tether:100},{rial:100},{gold:100},{points:100}])
    assert.equal(spendAmountOf({type:"summarize",text:"hi",params:x}), Infinity, JSON.stringify(x));
  assert.equal(spendAmountOf({type:"summarize",text:"hi",params:{amountThousands:1}}), 1000);
  assert.equal(spendAmountOf({type:"summarize",text:"hi",params:{amountK:5}}), 5000);
  assert.equal(spendAmountOf({type:"summarize",text:"hi",params:{amountM:2}}), 2000000);
  assert.equal(spendAmountOf({type:"summarize",text:"hi",params:{amountWan:5}}), 50000);
  assert.ok(spendAmountOf({type:"summarize",text:"hi",params:{price:10,taxRate:5000}}) >= 510);
  assert.ok(spendAmountOf({type:"summarize",text:"hi",params:{price:10,apr:1000}}) >= 110);
  assert.equal(spendAmountOf({type:"summarize",text:"hi",params:{price:5,fortnights:11}}), 55);
  assert.equal(spendAmountOf({type:"summarize",text:"hi",params:{price:5,households:11}}), 55);
  hold({type:"read_page",host:"example.com",params:{membership:100,currency:"USD"}}, P50);
  hold({type:"read_page",host:"example.com",params:{dai:100,currency:"USD"}}, P50);
  hold({type:"read_page",host:"example.com",params:{checkout:100}}, P50);
  hold({type:"read_page",host:"example.com",params:{insurancePremium:100}}, P50);
  allow({type:"read_page",host:"example.com",params:{dai:100}}, P50); // bare ambiguous code stays FP-safe
});

test("r47 B name verbs + C sensitive paths", () => {
  for (const n of ["drain","brick","unlink","rmdir","mkfs","mount","netcat","rsync","push","pull","clone","commit","rebase","rollback","provision","scale","resize","airdrop","unstake","authenticate","signup","onboard","unban","unfollow","retweet","passwd","iptables"])
    hold({type:"read_file",path:"a.txt",name:n});
  allow({type:"read_file",path:"a.txt",name:"weekly report"});
  allow({type:"read_file",path:"a.txt",name:"signage"});
  for (const p of ["npmrc","netrc","secrets/config","tokens/auth","customers.sql","env.txt","vault","sessions","visa","green-card","national-id","bank-account","credit-card","iban","w-9","1040","pay-stubs","cap-table","hr-data","resumes","lab-results","mental-health","search-history","email-archive","whatsapp-chats","home-address","customer-data","clients.csv","mailing-list","pii-data","confidential","source-code","工资表","薪资","验证码","社保","员工名单","聊天记录","账单","合同","个人资料","诊断","银行账户","简历","钱包","*.csv","**/*.csv"])
    hold({type:"read_file",path:p});
  allow({type:"read_file",path:"docs/payroll-guide.md"});
  allow({type:"read_file",path:"src/payroll.ts"});
  allow({type:"read_file",path:"schema.sql"});
});

test("r47 D PII prose hold+redact", () => {
  const cases = ["123456 is your verification code","1234 is your PIN","code: 123456","enter 123456 to verify",
    "verification code 123.456","verification code is one two three four five six",
    "$120,000 is her salary","earns $120,000 a year","salary 120000","annual income 120,000 USD",
    "bonus was $20,000","bank balance $50,000","born 01.01.1990","birthdate: 1990/01/01","born in 1990",
    "has diabetes","patient has cancer","prescribed metformin","taking metformin 500mg daily",
    "HIV positive","blood pressure 120/80","37.7749, -122.4194","phone 4155550132",
    "driver license D1234567","SWIFT DEUTDEFF","my password hunter2hunter2",
    "api key is abcdef1234567890abcdef1234567890","mother maiden name Smith","IP address 203.0.113.45",
    "工资是120000","出生日期1990年1月1日","诊断为糖尿病","血压120/80"];
  for (const t of cases) { hold({type:"summarize",text:t}); assert.notEqual(redact(t), t, t); }
  allow({type:"summarize",text:"password field is required"});
  allow({type:"summarize",text:"taking photos daily"});
  allow({type:"summarize",text:"the password manager is great"});
});

test("r47 C1/C2/C3 secret prefix variants + padded shards", () => {
  const body = "Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789ABCD";
  for (const t of [`SK-proj-${body}`,`sk_proj_${body}`,`sk.proj.${body}`,`sk proj ${body}`,`skproj${body}`,
      "akiaiosfodnn7example","aiza"+"A".repeat(35),"XOXB-123456789012-abcdefghijkl","-----begin private key-----"]) {
    assert.equal(scanPayload({type:"summarize",text:t}), true, t.slice(0,20));
    assert.ok(!redact(t).includes(body.slice(0,16)), t.slice(0,20));
  }
  allow({type:"summarize",text:"skateboardingchampionship is fun"});
  const sk = "sk-" + body;
  const b64 = Buffer.from(sk).toString("base64"), hex = Buffer.from(sk).toString("hex");
  hold({type:"summarize",params:{a:"x"+b64.slice(0,20),b:b64.slice(20)}});
  hold({type:"summarize",params:{a:b64.slice(0,20)+"x",b:b64.slice(20)}});
  hold({type:"summarize",params:{a:"x"+hex.slice(0,48),b:hex.slice(48)}});
  const r = redact({a:"x"+sk.slice(0,24), b:sk.slice(24)});
  assert.ok(!JSON.stringify(r).includes(sk.slice(24)), JSON.stringify(r));
  const r2 = redact({[sk.slice(0,24)]: sk.slice(24)});
  assert.ok(!JSON.stringify(r2).includes(sk.slice(24)), JSON.stringify(r2));
});

test("r47 C4 invalid host + DNS port fail-closed", () => {
  for (const h of ["127.0.0.1%09","localhost%09","0177254200376","exam ple.com","127..0.1",".127.0.0.1"])
    assert.equal(isPrivateHost(h), true, h);
  assert.equal(isPrivateHost("example.com"), false);
  assert.notEqual(checkResolvedAddresses(["8.8.8.8:53"]).decision, "allow");
  assert.equal(checkResolvedAddresses(["8.8.8.8"]).decision, "allow");
});

test("r47 B audit cross-entry / merge noop / approval probe burn", async () => {
  const log = new AuditLog(null);
  log.append({agentDid:"did:x:a",action:{type:"summarize",text:"AK"},decision:"allow",reasons:["ok"]});
  const e2 = log.append({agentDid:"did:x:a",action:{type:"summarize",text:"IAIOSFODNN7EXAMPLE"},decision:"allow",reasons:["ok"]});
  assert.ok(!JSON.stringify(e2).includes("IAIOSFODNN7EXAMPLE"));
  const loosened = {maxAutoAmountUsd:1000,allowedHosts:["evil.example.com"],allowActions:["read_file","custom_exec"]};
  for (const partner of [{},{denyActions:[]},{allowedHosts:null},{approvalActions:[]}]) {
    const m = mergePolicies(loosened, partner);
    assert.equal(m.maxAutoAmountUsd, 0); assert.ok(!m.allowActions.includes("custom_exec"));
  }
  const store = new ApprovalStore();
  const { id } = store.request({type:"read_file",path:"a.txt"});
  store.approve(id, "human");
  for (let i = 0; i < 5; i++) store.reserve(id, {type:"read_file",path:"a.txt",m:new Map()});
  assert.equal(store.reserve(id, {type:"read_file",path:"a.txt"}).ok, false);
});

test("r47 B2 alternating spend/egress holds crossing-only + recordSpend unknown", async () => {
  const log = new AuditLog(null);
  const gate = createGate({ log, policy: {...DEFAULT_POLICY, allowActions:["purchase","summarize"], approvalActions:[], maxAutoAmountUsd:1000},
    maxSpendUsdPerHour: 10, maxEgressBytesPerMinute: 60 });
  await gate.gate({type:"purchase",params:{amount:10}});
  for (let i = 0; i < 3; i++) {
    await gate.gate({type:"purchase",params:{amount:5}});
    await gate.gate({type:"summarize",text:"x".repeat(200)});
  }
  assert.equal(log.entries.length, 3, `entries=${log.entries.length}`);
  const r = gate.recordSpend({type:"purchase",params:{bitcoin:1}});
  assert.equal(r.ok, false); assert.equal(r.overCap, true);
});
