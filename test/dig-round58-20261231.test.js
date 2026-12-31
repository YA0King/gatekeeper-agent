// Round 58 self-audit. Two true gaps found by probe, both fixed:
// (1) Cross-field key+value split: keys were judged per-field only,
//     never as shard material, so {text: tail, params: {head: "v"}}
//     with an 8-16 char head evaluated allow and redact leaked both
//     shards verbatim (AKIA/ghp_/card-digit key forms too).
// (2) Approval alias: agent "agent1" self-approved as
//     "users/agent1" / "agent1@example.com" / "org.agent1" /
//     "agent1:extra" / "agent1\admin" / URL form (r54 covered
//     DID/bare-name only).
// Probed with no new finding: tool-param privilege (fetch
// POST/DELETE/method-in-params, nested toolCalls, host-vs-url
// mismatch), SSRF host shapes, checkResolvedAddresses /
// evaluateRedirectHop private+hops, parseActionJson dup-key/proto,
// audit two-instance interleave, concurrent gate spend, digest
// collisions, encoded-secret carriers (rot13/reversed/decimal/
// entities). Residual: pure hex-token split across fields/keys
// (32+32 hex) still scans clean — same value-side boundary as
// before (two MD5-shaped halves); mnemonic words as keys not joined.
import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, redact, scanPayload, DEFAULT_POLICY, ApprovalStore,
  checkResolvedAddresses, evaluateRedirectHop } from "../index.js";

const P = { ...DEFAULT_POLICY, maxAutoAmountUsd: 50, allowedHosts: ["example.com"] };
const hold = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
const allow = (a, p = P) => assert.equal(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
const SECRET = "sk-proj-Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789ABCD";

test("r58 key+value split secret holds (head-key and tail-key)", () => {
  for (const n of [8, 12, 16]) {
    hold({ type: "summarize", text: SECRET.slice(n), params: { [SECRET.slice(0, n)]: "v" } });
    hold({ type: "summarize", text: SECRET.slice(0, n), params: { [SECRET.slice(n)]: "v" } });
  }
  hold({ type: "summarize", text: "IOSFODNN7EXAMPLE", params: { AKIA: "v" } });
  hold({ type: "summarize", text: "NN7EXAMPLE", params: { AKIAIOSFOD: "v" } });
  hold({ type: "summarize", text: "Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789", params: { "ghp_": "v" } });
  hold({ type: "summarize", text: "42424242", params: { "42424242": "v" } });
  assert.equal(scanPayload({ text: SECRET.slice(16), params: { [SECRET.slice(0, 16)]: "v" } }), true);
});

test("r58 redact scrubs key shard and sibling tail, benign keys preserved", () => {
  for (const n of [8, 12, 16, 20]) {
    const out = JSON.stringify(redact({ type: "summarize", text: SECRET.slice(n), params: { [SECRET.slice(0, n)]: "v" } }));
    assert.ok(!out.includes(SECRET.slice(0, n)), `head ${n} leaked: ${out}`);
    assert.ok(!out.includes(SECRET.slice(n)), `tail ${n} leaked: ${out}`);
  }
  const tailKey = JSON.stringify(redact({ type: "summarize", text: SECRET.slice(0, 16), params: { [SECRET.slice(16)]: "v" } }));
  assert.ok(!tailKey.includes(SECRET.slice(16)), `tail-key leaked: ${tailKey}`);
  // Benign camelCase id keys / prose / ids are not manufactured holds
  // and survive redact untouched.
  allow({ type: "list", params: { orderId2024: "v", customerRef99: "w", invoiceNo123: "x" } });
  allow({ type: "summarize", text: "weekly report summary for the team meeting", params: { "item-1001-ab-order-2002-cd": "v" } });
  allow({ type: "summarize", text: "Hotel check-in 3pm, checkout 11am, room 1204." });
  assert.deepEqual(redact({ params: { orderId2024: "v" }, id: "item-1001-ab", note: "weekly report" }),
    { params: { orderId2024: "v" }, id: "item-1001-ab", note: "weekly report" });
  assert.equal(scanPayload(Object.fromEntries(
    Array.from({ length: 600 }, (_, i) => ["fieldname" + i, "value" + i]))), false);
});

test("r58 path/email/dot/colon alias cannot self-approve; distinct approver can", () => {
  const act = { type: "send_email", to: "a@example.com" };
  for (const [agent, approver] of [
    ["agent1", "users/agent1"], ["agent1", "example.com/agent1"],
    ["agent1", "agent1@example.com"], ["agent1@example.com", "agent1"],
    ["agent1", "org.agent1"], ["agent1", "agent1:extra"],
    ["agent1", "agent1\\admin"], ["agent1", "https://example.com/users/agent1"],
    ["agent1", "mailto:agent1@example.com"], ["did:example:agent1", "users/agent1"],
  ]) {
    const s = new ApprovalStore(60000);
    const id = s.request(act, agent);
    assert.equal(s.approve(id, approver).ok, false, `${agent} vs ${approver}`);
  }
  for (const [agent, approver] of [
    ["did:agent:alice", "did:human:bob"], ["did:t3n:agent", "owner@example.com"],
    ["agent1", "human:owner"], ["team:agent1", "team:human"],
    ["agent1", "users/human"], ["agent1", "human@example.com"],
  ]) {
    const s = new ApprovalStore(60000);
    const id = s.request(act, agent);
    assert.equal(s.approve(id, approver).ok, true, `${agent} vs ${approver}`);
  }
});

test("r58 probed angles with no new gap stay held (tool-param/host/DNS/redirect)", () => {
  hold({ type: "fetch", url: "https://example.com/api", method: "POST", body: "x=1" });
  hold({ type: "fetch", url: "https://example.com/api/1", method: "DELETE" });
  hold({ type: "fetch", host: "example.com", url: "https://evil.example.net/" });
  hold({ type: "summarize", text: "hi there friend", toolCalls: [{ name: "shell_exec", arguments: { command: "id" } }] });
  hold({ type: "read_file", path: "docs/guide.md", params: { path: "~/.ssh/id_rsa" } });
  assert.notEqual(checkResolvedAddresses(["::ffff:7f00:1"]).decision, "allow");
  assert.notEqual(checkResolvedAddresses(["8.8.8.8", "127.0.0.1"]).decision, "allow");
  assert.equal(checkResolvedAddresses(["8.8.8.8"]).decision, "allow");
  const P2 = { ...P, redirectContract: "regate-each-hop-v1" };
  assert.notEqual(evaluateRedirectHop({ from: "https://example.com/a",
    location: "https://evil.example.net/b", policy: P2 }).decision, "allow");
  assert.notEqual(evaluateRedirectHop({ from: "https://example.com/a",
    location: "https://example.com/b", policy: P2, resolvedAddresses: ["127.0.0.1"] }).decision, "allow");
});
