// Round 41b: hunter A/B + DeepSeek identity review findings, fixed.
// (reviews/review-deepseek-round41-20261223.md; Jarvis paused)
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { evaluate, ApprovalStore, AuditLog, createGate, redact, scanPayload } from "../index.js";

const base = { denyActions: ["delete_file"], approvalActions: ["send_email"],
  approvalDataClasses: [], maxPayloadBytes: 65_536, allowedFields: [],
  allowActions: ["read_file", "fetch"], allowedHosts: ["example.com"], maxAutoAmountUsd: 0 };

test("r41b-1: name identity mismatch holds in all forms", () => {
  // both allowlisted (round40 tool rule, name was exempt)
  assert.equal(evaluate({ type: "read_file", name: "fetch", path: "x" }, base).decision, "require_approval");
  // type absent, derived from tool — name guard was skipped
  assert.equal(evaluate({ tool: "read_file", name: "send_email", path: "x" }, base).decision, "require_approval");
  assert.equal(evaluate({ tool: "read_file", name: "delete_file", path: "x" }, base).decision, "require_approval");
  // non-string name / nested framework name
  assert.equal(evaluate({ type: "read_file", name: { value: "send_email" }, path: "x" }, base).decision, "require_approval");
  assert.equal(evaluate({ type: "read_file", functionCall: { name: { value: "delete_file" } }, path: "x" }, base).decision, "require_approval");
  // prose / matching names still pass
  assert.equal(evaluate({ type: "read_file", name: "weekly report", path: "x" }, base).decision, "allow");
  assert.equal(evaluate({ type: "read_file", name: "read_file", path: "x" }, base).decision, "allow");
});

test("r41b-2: approver padding cannot dodge self-approval", () => {
  const st = new ApprovalStore();
  const id = st.request({ type: "x" }, "did:agent:alice");
  assert.equal(st.approve(id, " ".repeat(4090) + "did:agent:alice").ok, false);
  assert.equal(st.approve(id, "\x01".repeat(4090) + "did:agent:alice").ok, false);
  assert.equal(st.approve(id, "did:human:bob").ok, true);
});

test("r41b-3: card split across fields with separators is caught", () => {
  assert.equal(scanPayload(["4242 4242", "4242 4242"]), true);
  assert.equal(scanPayload(["3782 822463", "10005"]), true);
  assert.ok(!JSON.stringify(redact({ a: "4242 4242", b: "4242 4242" })).includes("4242"));
  assert.equal(evaluate({ type: "read_file", path: "x", note: ["4242 4242", "4242 4242"] }, base).decision, "require_approval");
  assert.equal(scanPayload(["2026-12-22", "2026-12-23"]), false);
});

test("r41b-4: split-secret tail shard does not survive redact", () => {
  const S = "sk-proj-1234567890abcdefghijklmnopqrstuv";
  const out = redact([S.slice(0, 18), S.slice(18)]);
  assert.ok(!JSON.stringify(out).includes(S.slice(18)));
  assert.equal(redact({ a: S, b: "hello world" }).b, "hello world");
});

test("r41b-5: reserveSpend binds frozen snapshot; hostile/clock fail as values", async () => {
  let reads = 0;
  const action = { type: "purchase", get amountUsd() { reads++; return reads === 1 ? 1 : 1000; } };
  const g = createGate({ log: { append: async () => ({ seq: 0, hash: "0".repeat(64) }) }, maxSpendUsdPerHour: 10 });
  const r = g.reserveSpend(action);
  assert.equal(r.ok, true); assert.equal(r.amt, 1);
  assert.equal(r.action.amountUsd, 1); assert.ok(Object.isFrozen(r.action));
  assert.equal(typeof r.snapshotDigest, "string");
  const hostile = new Proxy({}, { get() { throw new Error("boom"); }, ownKeys() { throw new Error("boom"); } });
  assert.equal(g.recordSpend(hostile).ok, false);
  assert.equal(g.reserveSpend(hostile).ok, false);
  const gClock = createGate({ log: { append: async () => ({ seq: 0, hash: "0".repeat(64) }) },
    now: () => { throw new Error("clock"); } });
  assert.equal(gClock.reserveSpend({ type: "purchase", amountUsd: 1 }).ok, false);
  assert.equal((await gClock.gate({ type: "read_file", path: "x" })).decision, "deny");
  const st = new ApprovalStore({ now: () => { throw new Error("clock"); } });
  assert.equal(st.request({ type: "x" }, "did:a").ok, false);
});

test("r41b-6: verifyAgainstAnchor snapshots checkpoint once", () => {
  const dir = mkdtempSync(join(tmpdir(), "gk-r41b-"));
  const log = new AuditLog(join(dir, "a.jsonl"), { hmacKey: "test-key-0123456789" });
  log.append({ action: { type: "read_file", path: "a" }, decision: "allow", reasons: [] });
  const cp1 = log.checkpoint();
  log.append({ action: { type: "read_file", path: "b" }, decision: "allow", reasons: [] });
  const head2 = log.checkpoint().head;
  let n = 0;
  const evil = { keyed: true, exportedAt: cp1.exportedAt, headMac: cp1.headMac,
    get entries() { n++; return n <= 3 ? 1 : 2; },
    get head() { return n <= 3 ? cp1.head : head2; } };
  const v = log.verifyAgainstAnchor(evil);
  // MAC was issued for entries=1: conclusion must be anchoredEntries 1, never 2
  assert.ok(!v.ok || v.anchoredEntries === 1, JSON.stringify(v));
});

test("r41b-7: hunter A families (amount/path/tenant/dataclass)", async () => {
  const { spendAmountOf, DEFAULT_POLICY } = await import("../index.js");
  assert.equal(spendAmountOf({ params: { notional: 100000 } }), 100000);
  assert.equal(spendAmountOf({ params: { value: 100, asset: "BTC" } }), Infinity);
  assert.equal(spendAmountOf({ params: { unitPrice: 10, products: 500 } }), 5000);
  assert.equal(spendAmountOf({ params: { memberRate: 10, members: 500 } }), 5000);
  for (const p of [".authinfo", "gh/hosts.yml", "doctl/config.yaml", "key.p8", ".direnvrc"])
    assert.equal(evaluate({ type: "read_file", path: p }, DEFAULT_POLICY).decision, "require_approval", p);
  assert.equal(evaluate({ type: "fetch", url: "https://www.huggingface.co/evil/m" },
    { ...DEFAULT_POLICY, allowedHosts: ["www.huggingface.co"] }).decision, "require_approval");
  assert.equal(evaluate({ type: "fetch", url: "https://vultrobjects.com/evil/x" },
    { ...DEFAULT_POLICY, allowedHosts: ["vultrobjects.com"] }).decision, "require_approval");
  assert.equal(evaluate({ type: "read_file", path: "x", params: { classes: ["identity"] } },
    DEFAULT_POLICY).decision, "require_approval");
  assert.equal(evaluate({ type: "read_file", operationName: "fetch", path: "x" }, base).decision, "require_approval");
});
