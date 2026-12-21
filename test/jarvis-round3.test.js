// Jarvis GPT-6 round-3 review points, each reproduced then fixed/recorded.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, appendFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { evaluate, gate, createGate, AuditLog, ApprovalStore, DEFAULT_POLICY, snapshotAction, spendAmountOf } from "../index.js";

const pol = { ...DEFAULT_POLICY, allowedHosts: ["example.com"], maxAutoAmountUsd: 50 };
const held = (a, p = pol) => assert.equal(evaluate(a, p).decision, "require_approval", JSON.stringify(a));

test("jarvis1: currency/unit confusion cannot undercount spend", () => {
  held({ type: "read_page", host: "example.com", amount: 1, currency: "BTC" }); // was allow ($1)
  held({ type: "read_page", host: "example.com", amount: 40, currency: "EUR" });
  held({ type: "read_page", host: "example.com", amount: 100, currency: "JPY" });
  held({ type: "calculate", params: { eth: 1 } });
  held({ type: "calculate", params: { btc: 0.01 } });
  held({ type: "calculate", params: { credits: 9 } });
  assert.equal(spendAmountOf({ params: { eth: 1 } }), Infinity);
  assert.equal(spendAmountOf({ amount: 1, currency: "BTC" }), Infinity);
  // cents convert exactly; USD explicit still works; zero unknown-unit is zero
  assert.equal(spendAmountOf({ params: { cents: 10000 } }), 100);
  assert.equal(spendAmountOf({ params: { amountCents: 250 } }), 2.5);
  assert.equal(evaluate({ type: "read_page", host: "example.com", amount: 40, currency: "USD" }, pol).decision, "allow");
  assert.equal(evaluate({ type: "calculate", params: { eth: 0 } }, pol).decision, "allow");
  assert.ok(evaluate({ type: "calculate", params: { eth: 1 } }, pol).codes.includes("UNKNOWN_CURRENCY"));
});

test("jarvis2: pending approvals reserve budget; mass-approve cannot blow cap", async () => {
  const g = createGate({ log: new AuditLog(null), policy: { ...pol, maxAutoAmountUsd: 1000 }, maxSpendUsdPerHour: 50, maxActionsPerMinute: 100 });
  const r1 = g.reserveSpend({ type: "purchase", amountUsd: 40 });
  assert.equal(r1.ok, true);
  const r2 = g.reserveSpend({ type: "purchase", amountUsd: 40 });
  assert.equal(r2.ok, false, "second pending 40 must not fit under 50 cap");
  assert.equal(g.stats().pendingSpendLastHourUsd, 40);
  // allowed spend also sees the pending reservation
  assert.equal((await g.gate({ type: "calculate", params: { amountUsd: 20 } })).decision, "require_approval");
  assert.equal(g.releaseSpend(r1.id).ok, true);
  assert.equal(g.reserveSpend({ type: "purchase", amountUsd: 40 }).ok, true);
  const r3 = g.reserveSpend({ type: "purchase", amountUsd: 5 });
  assert.equal(g.commitSpend(r3.id).ok, true);
  assert.equal(g.stats().spendLastHourUsd, 45);
  // recordSpend truthfully flags over-cap instead of hiding it
  const rec = g.recordSpend({ type: "purchase", amountUsd: 40 });
  assert.equal(rec.overCap, true); assert.equal(rec.ok, false);
  assert.equal(g.reserveSpend({ params: { eth: 1 } }).ok, false);
});

test("jarvis3: identity aliases — approval binding exact, self-approval normalized", () => {
  const act = { type: "purchase", amountUsd: 5 };
  const s = new ApprovalStore();
  const id = s.request(act, "did:t3n:ABC");
  s.approve(id, "owner");
  assert.equal(s.consume(id, act, "did:t3n:abc").ok, false, "alias cannot spend token (fail-closed)");
  const s2 = new ApprovalStore();
  const id2 = s2.request(act, "Agent-1");
  assert.equal(s2.approve(id2, "agent1").ok, false, "alias self-approval blocked");
  assert.equal(s2.approve(id2, " AGENT 1 ").ok, false);
  assert.equal(s2.approve(id2, "owner").ok, true);
  // rate limit is per-gate-instance global, not per-agentId bucket: alias irrelevant
});

test("jarvis4: error/verdict/audit never amplify payload or echo secrets", async () => {
  const secret = "sk-" + "A".repeat(48), big = "x".repeat(200_000);
  for (const a of [
    { type: "read_page", host: "example.com", note: secret + big },
    { type: "x".repeat(100_000) },
    { type: "read_page", host: "example.com", params: { apiKey: secret, blob: big } },
  ]) {
    const v = evaluate(a, pol);
    assert.ok(JSON.stringify(v).length < 2000 && !JSON.stringify(v).includes(secret));
  }
  const log = new AuditLog(null);
  const v = await gate({ type: "read_page", host: "example.com", note: secret + big }, { log, policy: pol });
  assert.ok(JSON.stringify(v).length < 2000 && !JSON.stringify(log.entries).includes(secret));
  assert.ok(JSON.stringify(log.entries).length < 5000, "audit entry bounded");
});

test("jarvis5: 'false' string booleans fail closed", () => {
  held({ type: "read_page", host: "example.com", personalData: "false" });
  held({ type: "read_page", host: "example.com", irreversible: "false" });
  held({ type: "read_page", host: "example.com", followRedirects: "false" }); // was allow; truthy downstream
  held({ type: "calculate", params: { personalData: "false" } });
  assert.equal(evaluate({ type: "fetch", url: "https://example.com", followRedirects: false }, pol).decision, "allow");
});

test("jarvis6: typo'd config keys throw/deny, never silently default", async () => {
  assert.throws(() => createGate({ log: new AuditLog(null), policy: pol, maxSpendUsdPerHou: 10 }), /unknown createGate option/);
  assert.throws(() => createGate({ log: new AuditLog(null), maxActionsPerMinut: 5 }), TypeError);
  assert.throws(() => new ApprovalStore({ ttlMss: 1000 }), /unknown ApprovalStore option/);
  assert.throws(() => new AuditLog(null, { hmacKye: "x" }), /unknown AuditLog option/);
  assert.equal((await gate({ type: "read_page", host: "example.com" }, { log: new AuditLog(null), polciy: pol })).decision, "deny");
  held({ type: "read_page", host: "example.com" }, { ...pol, maxAutoAmountUsdd: 999 }); // policy typo already held
});

test("jarvis7: half-line audit tail — fail-closed, explicit recovery only", () => {
  const p = join(mkdtempSync(join(tmpdir(), "gk-")), "a.jsonl");
  const l1 = new AuditLog(p);
  l1.append({ action: { type: "read_page" }, decision: "allow", reasons: [] });
  appendFileSync(p, '{"seq":1,"decis'); // crash mid-append, no newline
  const l2 = new AuditLog(p);
  assert.equal(l2.verify().ok, false);
  assert.throws(() => l2.append({ action: { type: "read_page" }, decision: "allow", reasons: [] }), /corrupt/);
  const rec = l2.recoverIncompleteTail();
  assert.equal(rec.ok, true); assert.equal(rec.entries, 1);
  assert.equal(l2.verify().ok, true);
  l2.append({ action: { type: "read_page" }, decision: "allow", reasons: [] });
  assert.equal(new AuditLog(p).verify().ok, true);
  // newline-terminated garbage is NOT recoverable (possible tamper)
  appendFileSync(p, "garbage\n");
  const l3 = new AuditLog(p);
  assert.equal(l3.recoverIncompleteTail().ok, false);
  assert.equal(l3.verify().ok, false);
});

test("jarvis8: evaluated snapshot is the executed object (frozen, mutation-proof)", () => {
  const raw = { type: "read_page", host: "example.com", amountUsd: 1, params: { amountUsd: 1 } };
  const snap = snapshotAction(raw); // integration.mjs pattern: execute THIS
  raw.host = "evil.com"; raw.amountUsd = 99999; raw.params.amountUsd = 99999;
  assert.equal(evaluate(snap, pol).decision, "allow");
  assert.equal(snap.host, "example.com"); assert.equal(snap.params.amountUsd, 1);
  assert.ok(Object.isFrozen(snap) && Object.isFrozen(snap.params));
  assert.throws(() => { snap.amountUsd = 5; }, TypeError);
  // approval digest binds the same object: mutated copy cannot spend token
  const s = new ApprovalStore(); const id = s.request(snap, "did:t3n:a"); s.approve(id, "owner");
  assert.equal(s.consume(id, raw, "did:t3n:a").ok, false);
});
