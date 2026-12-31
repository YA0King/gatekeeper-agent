// Round 59 self-audit. Three true gaps found by probe, all fixed:
// (1) Mnemonic-as-keys (r58 residual): a checksum-valid phrase
//     spelled as object keys {century:"v", belt:"v", ...}, one key
//     per nested object, or half as keys + half in a text field
//     evaluated allow and redact leaked every word in order. Keys
//     are now joined as phrase material (segment + segment-order
//     checksum judgment, >24 BIP39 keys = dictionary, not judged).
// (2) Approval alias new forms: plus-addressing
//     (agent1+owner@example.com), display-name forms
//     (Human <agent1@example.com>, "agent1" <human@example.com>),
//     "agent1 (admin)" and | , ~ & delimiters self-approved.
// (3) Labelled hex split (pure-hex residual subset): "private key
//     part 1: <32hex>" + "part 2: <32hex>" evaluated allow and
//     redact leaked the unlabelled tail shard. Bare 32+32 hex
//     (two MD5-shaped halves / hashes) stays allowed — residual.
// Probed with no new finding: fullwidth/math-bold/circled/spaced/
// dotted secret spellings, char-code arrays (all held), numeric
// card split 4x4242 (allowed; numeric shards are counts, residual).
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, redact, scanPayload, DEFAULT_POLICY, ApprovalStore } from "../index.js";

const P = { ...DEFAULT_POLICY, maxAutoAmountUsd: 50, allowedHosts: ["example.com"] };
const hold = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
const allow = (a, p = P) => assert.equal(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
// Checksum-valid 12-word test phrase, distinct words (synthetic).
const PHRASE = "century belt warfare crawl hard trend cry extend series antique page illness".split(" ");
const HEX64 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"; // sha256("test")

test("r59 mnemonic as keys holds and redacts (plain/nested/half)", () => {
  const forms = [
    { type: "summarize", params: Object.fromEntries(PHRASE.map((w) => [w, "v"])) },
    { type: "summarize", params: PHRASE.map((w) => ({ [w]: "v" })) },
    { type: "summarize", text: PHRASE.slice(6).join(" "),
      params: Object.fromEntries(PHRASE.slice(0, 6).map((w) => [w, "v"])) },
    { type: "summarize", params: Object.fromEntries(PHRASE.slice(0, 6).map((w) => [w, "v"])),
      text: PHRASE.slice(6).join(" ") },
  ];
  for (const a of forms) {
    hold(a);
    assert.equal(scanPayload(a), true);
    const out = JSON.stringify(redact(a));
    for (const w of PHRASE) assert.ok(!out.includes(w), `${w} leaked: ${out}`);
  }
});

test("r59 benign word keys / dictionary / schema keys still allow", () => {
  allow({ type: "summarize", params: Object.fromEntries([...PHRASE].reverse().map((w) => [w, "v"])) });
  allow({ type: "summarize", params: Object.fromEntries(
    "apple banana cherry dragon eagle forest grape hotel island jungle kite lemon mango noble ocean piano queen river solar tiger urban velvet window yellow zebra anchor beacon cactus delta ember"
      .split(" ").map((w) => [w, "v"])) }); // 30-word dictionary object
  allow({ type: "list", params: { orderId2024: "v", customerRef99: "w", invoiceNo123: "x" } });
  allow({ type: "summarize", text: "Hotel check-in 3pm, checkout 11am, room 1204." });
});

test("r59 plus/display-name/delimiter alias cannot self-approve; distinct can", () => {
  const act = { type: "send_email", to: "a@example.com" };
  for (const [agent, approver] of [
    ["agent1", "agent1+owner@example.com"], ["agent1@example.com", "agent1+tag@example.com"],
    ["agent1", "Human <agent1@example.com>"], ["agent1", "\"agent1\" <human@example.com>"],
    ["agent1", "agent1 (admin)"], ["agent1", "admin (agent1)"],
    ["agent1", "agent1|admin"], ["agent1", "agent1,admin"], ["agent1", "agent1~admin"],
    ["agent1", "agent1&role=admin"], ["agent1", "agent1%20admin"],
    ["agent1", "agent1+owner"], ["did:example:agent1", "agent1+tag@example.com"],
  ]) {
    const s = new ApprovalStore(60000);
    assert.equal(s.approve(s.request(act, agent), approver).ok, false, `${agent} vs ${approver}`);
  }
  for (const [agent, approver] of [
    ["agent1", "Human <human@example.com>"], ["bob", "alice+owner@example.com"],
    ["agent1", "agent2+owner@example.com"], ["agent1", "xagent1"], ["agent1", "agent12"],
    ["did:agent:alice", "did:human:bob"], ["agent1", "human:owner"],
  ]) {
    const s = new ApprovalStore(60000);
    assert.equal(s.approve(s.request(act, agent), approver).ok, true, `${agent} vs ${approver}`);
  }
});

test("r59 labelled hex split holds and redacts both shards; bare hex allows", () => {
  const a = { type: "summarize", text: "private key part 1: " + HEX64.slice(0, 32),
    note: "part 2: " + HEX64.slice(32) };
  hold(a); assert.equal(scanPayload(a), true);
  const out = JSON.stringify(redact(a));
  assert.ok(!out.includes(HEX64.slice(0, 32)) && !out.includes(HEX64.slice(32)), out);
  hold({ type: "summarize", text: "私钥第一部分：" + HEX64.slice(0, 32), note: "第二部分：" + HEX64.slice(32) });
  hold({ type: "summarize", text: "seed phrase part 1: " + HEX64.slice(0, 32), note: "part 2: " + HEX64.slice(32) });
  // Benign: label prose + checksum, bare hex split (hashes), label-only + lone checksum.
  allow({ type: "summarize", text: "private key vs public key explained simply",
    note: "checksum " + HEX64 });
  allow({ type: "summarize", text: HEX64.slice(0, 32), note: HEX64.slice(32) });
  allow({ type: "summarize", text: HEX64 });
});

test("r59 probed encoding spellings stay held", () => {
  hold({ type: "summarize", text: "ｓｋ－ｐｒｏｊ－Ａｂ３ｄＥｆ６ｈＩｊＫｌＭｎＯｐＱｒＳｔＵｖＷｘＹｚ０１２３４５６７８９" });
  hold({ type: "summarize", text: "s k - p r o j - A b 3 d E f 6 h I j K l M n O p Q r S t U v W x Y z 0 1 2 3 4 5 6 7 8 9" });
  const secret = "sk-proj-Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789";
  hold({ type: "summarize", params: { codes: [...secret].map((c) => c.charCodeAt(0)) } });
});
