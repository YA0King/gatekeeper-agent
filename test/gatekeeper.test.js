import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, redact, mergePolicies, DEFAULT_POLICY } from "../src/policy.js";
import { AuditLog, actionDigest, canonical } from "../src/audit.js";
import { gate } from "../src/gatekeeper.js";

test("read-only action is allowed", () => {
  assert.equal(evaluate({ type: "calculate", expression: "1+1" }).decision, "allow");
  assert.equal(evaluate({ type: "read_page", host: "example.com" },
    { ...DEFAULT_POLICY, allowedHosts: ["example.com"] }).decision, "allow");
});
test("sending email with personal data needs approval", () => {
  const v = evaluate({ type: "send_email", personalData: true });
  assert.equal(v.decision, "require_approval");
  assert.ok(v.reasons.length >= 2);
});
test("any spend needs approval by default", () => {
  assert.equal(evaluate({ type: "purchase", amountUsd: 0.01 }).decision, "require_approval");
});
test("deny-listed action is denied outright", () => {
  assert.equal(evaluate({ type: "export_private_key" }).decision, "deny");
});
test("secrets and PII are redacted before logging", () => {
  const r = redact({ apiKey: "sk-123", note: "mail me at a@b.com or 13812345678" });
  assert.equal(r.apiKey, "[REDACTED]");
  assert.ok(!r.note.includes("a@b.com") && !r.note.includes("13812345678"));
});
test("audit chain verifies and detects tampering", () => {
  const log = new AuditLog();
  log.append({ agentDid: "did:t3n:test", action: { type: "read_page" }, decision: "allow", reasons: [] });
  log.append({ agentDid: "did:t3n:test", action: { type: "purchase", amountUsd: 5 }, decision: "require_approval", reasons: ["spend"] });
  assert.equal(log.verify().ok, true);
  log.entries[0].decision = "deny"; // tamper
  assert.equal(log.verify().ok, false);
});
test("analytics counts only real entries", () => {
  const log = new AuditLog();
  log.append({ agentDid: "did:t3n:a", action: {}, decision: "allow", reasons: [] });
  const a = log.analytics();
  assert.equal(a.totalDecisions, 1);
  assert.equal(a.uniqueAgentDids, 1);
});


import { ApprovalStore } from "../src/approval.js";
test("unknown action fails closed", () => {
  assert.equal(evaluate({ type: "teleport_funds" }).decision, "require_approval");
  assert.equal(evaluate({ type: "shell_exec", command: "rm -rf /" }).decision, "require_approval");
  assert.equal(evaluate(null).decision, "require_approval");
});
test("alias/case bypass blocked", () => {
  assert.equal(evaluate({ type: " Send-Email " }).decision, "require_approval");
  assert.equal(evaluate({ type: "EXPORT_PRIVATE_KEY" }).decision, "deny");
});
test("amount tricks blocked", () => {
  assert.equal(evaluate({ type: "read_page", amount: -50 }).decision, "require_approval");
  assert.equal(evaluate({ type: "read_page", price: "9.99" }).decision, "require_approval");
  assert.equal(evaluate({ type: "read_page", amountUsd: "abc" }).decision, "require_approval");
});
test("lying flags: payload scan catches secrets/PII", () => {
  assert.equal(evaluate({ type: "read_page", personalData: false, note: "key sk-1234567890abcdefghij" }).decision, "require_approval");
  assert.equal(evaluate({ type: "fetch", url: "https://x.com/?token=abc123456" }).decision, "require_approval");
  assert.equal(evaluate({ type: "fetch", method: "POST" }).decision, "require_approval");
});
test("redaction covers JWT/AWS/GitHub/Bearer/PEM/nested", () => {
  const r = redact({ a: "Bearer abcdefgh12345678", b: "AKIAIOSFODNN7EXAMPLE", c: "ghp_1234567890abcdefghij1234", d: { sessionCookie: "xyz" }, e: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature1" });
  const s = JSON.stringify(r);
  assert.ok(!s.includes("AKIA") && !s.includes("ghp_") && !s.includes("xyz") && !s.includes("eyJhbG"));
});
test("audit: removal, reorder, truncation detected", () => {
  const log = new AuditLog();
  for (let i = 0; i < 3; i++) log.append({ agentDid: "did:t3n:a", action: { type: "read_page" }, decision: "allow", reasons: [] });
  const cp = log.checkpoint();
  assert.equal(log.verify(cp.head).ok, true);
  log.entries.splice(1, 1);
  assert.equal(log.verify().ok, false);
  const log2 = new AuditLog();
  for (let i = 0; i < 3; i++) log2.append({ agentDid: "did:t3n:a", action: { type: "read_page" }, decision: "allow", reasons: [] });
  log2.entries.pop(); // tail truncation
  assert.equal(log2.verify(cp.head).ok, false);
});
test("analytics excludes offline pseudo-DID", () => {
  const log = new AuditLog();
  log.append({ action: { type: "read_page" }, decision: "allow", reasons: [] });
  assert.equal(log.analytics().uniqueAgentDids, 0);
});
test("approval bound to exact action, single-use", () => {
  const store = new ApprovalStore();
  const id = store.request({ type: "purchase", amountUsd: 5 });
  assert.equal(store.consume(id, { type: "purchase", amountUsd: 5 }).ok, false); // not approved
  const id2 = store.request({ type: "purchase", amountUsd: 5 });
  store.approve(id2, "owner");
  assert.equal(store.consume(id2, { type: "purchase", amountUsd: 5000 }).ok, false); // bait-switch
  const id3 = store.request({ type: "purchase", amountUsd: 5 });
  store.approve(id3, "owner");
  assert.equal(store.consume(id3, { type: "purchase", amountUsd: 5 }).ok, true);
  assert.equal(store.consume(id3, { type: "purchase", amountUsd: 5 }).ok, false); // replay
});
test("approval digest binds exact recipient (review P1)", () => {
  const s = new ApprovalStore();
  const id = s.request({ type: "send_email", to: "alice@example.com" });
  s.approve(id, "owner");
  assert.equal(s.consume(id, { type: "send_email", to: "attacker@example.com" }).ok, false);
});
test("serialized JSON secret redacted+flagged (review P1)", () => {
  const a = { type: "search", query: '{"password":"hunter2"}' };
  assert.equal(evaluate(a).decision, "require_approval");
  assert.ok(!JSON.stringify(redact(a)).includes("hunter2"));
});
test("SSRF private host blocked (review P1)", () => {
  assert.equal(evaluate({ type: "fetch", url: "http://169.254.169.254/latest/meta-data/" }).decision, "require_approval");
  assert.equal(evaluate({ type: "fetch", url: "http://localhost:8080/admin" }).decision, "require_approval");
});

// --- AWS Quick / GPT-6 Astra review regressions (2026-12-21) ---
test("whitelist ALLOW: network action needs explicit host allowlist", () => {
  assert.equal(evaluate({ type: "fetch", url: "https://example.com/" }).decision, "require_approval");
  assert.equal(evaluate({ type: "fetch" }).decision, "require_approval");
  assert.equal(evaluate({ type: "read_page", host: "evil.example" },
    { ...DEFAULT_POLICY, allowedHosts: ["example.com"] }).decision, "require_approval");
  // Round-40 exact-by-default: bare entry approves only itself;
  // subdomain grants are explicit "*.parent" entries.
  assert.equal(evaluate({ type: "fetch", url: "https://api.example.com/x" },
    { ...DEFAULT_POLICY, allowedHosts: ["example.com"] }).decision, "require_approval");
  assert.equal(evaluate({ type: "fetch", url: "https://api.example.com/x" },
    { ...DEFAULT_POLICY, allowedHosts: ["*.example.com"] }).decision, "allow");
});
test("exception exits are redacted and fail-closed", () => {
  const evil = { type: "calculate" };
  Object.defineProperty(evil, "note", { enumerable: true, get() { throw new Error("sk-leakme1234567890"); } });
  const v = evaluate(evil);
  assert.ok(!JSON.stringify(v).includes("leakme"));
  const circ = { type: "calculate", apiKey: "sk-circularsecret123" }; circ.self = circ;
  assert.ok(!JSON.stringify(redact(circ)).includes("circularsecret"));
  assert.equal(redact({ n: 10n }).n, "[REDACTED:bigint]");
  assert.ok(!JSON.stringify(redact({ "password=hunter2": 1 })).includes("hunter2"));
});
test("digest: full-parameter canonical, no serialization collisions", () => {
  assert.equal(actionDigest({ a: 1, b: 2 }), actionDigest({ b: 2, a: 1 })); // key order free
  assert.notEqual(actionDigest({ a: undefined }), actionDigest({}));
  assert.notEqual(actionDigest({ a: 1n }), actionDigest({ a: 1 }));
  assert.notEqual(actionDigest({ a: NaN }), actionDigest({ a: null }));
  assert.equal(actionDigest({ a: -0 }), actionDigest({ a: 0 }));
  assert.notEqual(canonical({ x: "e\u0301" }), canonical({ x: "\u00e9" })); // exact bytes, no NFC merging (executor byte-semantics)
  assert.notEqual(actionDigest({ type: "purchase", amountUsd: 5, memo: "a" }),
                  actionDigest({ type: "purchase", amountUsd: 5, memo: "b" }));
});
test("approval token: atomic consume, identity binding, no approver swap", async () => {
  const s = new ApprovalStore();
  const id = s.request({ type: "purchase", amountUsd: 5 }, "did:t3n:agent1");
  assert.equal(s.approve(id, "owner").ok, true);
  assert.equal(s.approve(id, "attacker").ok, false);
  const results = await Promise.all([
    Promise.resolve().then(() => s.consume(id, { type: "purchase", amountUsd: 5 }, "did:t3n:agent1")),
    Promise.resolve().then(() => s.consume(id, { type: "purchase", amountUsd: 5 }, "did:t3n:agent1")),
    Promise.resolve().then(() => s.consume(id, { type: "purchase", amountUsd: 5 }, "did:t3n:agent1")),
  ]);
  assert.equal(results.filter((r) => r.ok).length, 1); // exactly one winner
  const id2 = s.request({ type: "purchase", amountUsd: 5 }, "did:t3n:agent1");
  s.approve(id2, "owner");
  assert.equal(s.consume(id2, { type: "purchase", amountUsd: 5 }, "did:t3n:other").ok, false);
});
test("HMAC audit: whole-chain rewrite without key detected", () => {
  const log = new AuditLog(null, { hmacKey: "test-key-not-a-real-secret" });
  log.append({ agentDid: "did:t3n:a", action: { type: "calculate" }, decision: "allow", reasons: [] });
  log.append({ agentDid: "did:t3n:a", action: { type: "purchase", amountUsd: 5 }, decision: "require_approval", reasons: [] });
  assert.equal(log.verify().ok, true);
  assert.equal(log.checkpoint().keyed, true);
  // Attacker rewrites history and recomputes the unkeyed chain correctly:
  const forged = new AuditLog();
  forged.append({ agentDid: "did:t3n:a", action: { type: "calculate" }, decision: "allow", reasons: [] });
  forged.append({ agentDid: "did:t3n:a", action: { type: "purchase", amountUsd: 5 }, decision: "allow", reasons: [] });
  const victim = new AuditLog(null, { hmacKey: "test-key-not-a-real-secret" });
  victim.entries = forged.entries; victim.lastHash = forged.lastHash;
  assert.equal(victim.verify().ok, false); // no valid MACs
  const noKey = new AuditLog(); noKey.entries = log.entries;
  assert.equal(noKey.verify().ok, false); // keyed log + no key = fail closed
  const wrongKey = new AuditLog(null, { hmacKey: "wrong" }); wrongKey.entries = log.entries;
  assert.equal(wrongKey.verify().ok, false);
});
test("return values are redacted (gate + evaluate reasons)", async () => {
  const log = new AuditLog();
  const v = await gate({ type: "fetch", url: "https://x.com/?token=sk-returnsecret123456" }, { log });
  assert.ok(!JSON.stringify(v).includes("returnsecret"));
  const broken = { append() { throw new Error("disk full sk-logsecret123456"); } };
  const v2 = await gate({ type: "calculate" }, { log: broken });
  assert.equal(v2.decision, "deny"); // unlogged actions do not run
  assert.ok(!JSON.stringify(v2).includes("logsecret"));
});
test("deny-overrides policy merge only tightens", () => {
  const a = { ...DEFAULT_POLICY, allowedHosts: ["example.com", "other.com"], maxAutoAmountUsd: 10 };
  const b = { ...DEFAULT_POLICY, allowedHosts: ["example.com"], maxAutoAmountUsd: 0,
              denyActions: [...DEFAULT_POLICY.denyActions, "fetch"],
              approvalActions: [...DEFAULT_POLICY.approvalActions, "calculate"] };
  const m = mergePolicies(a, b);
  assert.ok(!m.allowActions.includes("fetch"));      // deny beats allow
  assert.ok(!m.allowActions.includes("calculate"));  // approval beats allow
  assert.deepEqual(m.allowedHosts, ["example.com"]); // intersection
  assert.equal(m.maxAutoAmountUsd, 0);               // min
  assert.equal(evaluate({ type: "fetch", url: "https://example.com/" }, m).decision, "deny");
  const both = { ...DEFAULT_POLICY, allowActions: ["wipe"], denyActions: ["wipe"] };
  assert.equal(evaluate({ type: "wipe" }, both).decision, "deny");
});
