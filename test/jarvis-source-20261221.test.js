// Jarvis GPT-6 source review (37 items) regressions, 2026-12-21.
// Each assertion was reproduced locally before fixing; items already
// fixed by parallel rounds are pinned here too.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync, statSync, chmodSync, symlinkSync, cpSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFileSync } from "node:child_process";
import * as G from "../index.js";

const P = (o = {}) => ({ ...G.DEFAULT_POLICY, ...o });
const S = "sk-" + "A".repeat(24);
const B = Buffer.from(S).toString("base64");
const held = (a, p) => assert.notEqual(G.evaluate(a, p).decision, "allow", JSON.stringify(a));

test("jarvis-src policy 1-10: binding, alias, proto, merge, amounts, scheme, redirect", () => {
  let c = 0;
  const flip = { get type() { return c++ ? "shell_exec" : "calculate"; }, params: {} };
  const v = G.evaluate(flip);
  assert.equal(v.decision, "allow");
  assert.equal(v.snapshotDigest, G.snapshotDigest({ type: "calculate", params: {} }));
  assert.notEqual(v.snapshotDigest, G.snapshotDigest({ type: "shell_exec", params: {} }));
  held({ type: "read_file", toolname: "delete_file", path: "/tmp/x" });
  held({ type: "read_file", ToolName: "delete_file", path: "/tmp/x" });
  const danger = JSON.parse('{"type":"calculate","params":{"__proto__":{"x":1}}}');
  held(danger);
  assert.notEqual(G.evaluateShadow(danger).decision, "allow");
  held({ type: "calculate", get params() { return JSON.parse('{"__proto__":{"x":1}}'); } });
  assert.throws(() => G.mergePolicies(P({ denyActions: 42 })), TypeError);
  assert.throws(() => G.mergePolicies(P({ denyActions: [42] })), TypeError);
  const shop = P({ allowedHosts: ["shop.example.test"], maxAutoAmountUsd: 10 });
  held({ type: "fetch", url: "https://shop.example.test/?amount=1,000" }, shop);
  held({ type: "fetch", url: "https://shop.example.test/?amount=%24100" }, shop);
  assert.equal(G.spendAmountOf({ type: "fetch", url: "https://shop.example.test/?amount=1,000" }), 1000);
  assert.equal(G.spendAmountOf({ type: "fetch", url: "https://shop.example.test/?amount=%24100" }), 100);
  held({ type: "fetch", url: "https://shop.example.test/quote?amount=1&currency=BTC" }, shop);
  assert.equal(G.spendAmountOf({ type: "fetch", url: "https://shop.example.test/?amount=1&currency=BTC" }), Infinity);
  held({ type: "calculate", params: { unitPrice: 2, quantity: 100 } }, P({ maxAutoAmountUsd: 10 }));
  assert.equal(G.spendAmountOf({ params: { unitPrice: 2, quantity: 100 } }), 200);
  let deep = { amount: 100 }; for (let i = 0; i < 40; i++) deep = { params: deep };
  assert.equal(G.spendAmountOf({ type: "calculate", params: deep }), Infinity);
  held({ type: "fetch", url: "ftp:files.example.test" }, P({ allowedHosts: ["files.example.test"] }));
  held({ type: "fetch", url: "file:files.example.test" }, P({ allowedHosts: ["files.example.test"] }));
  // redirect contract: action self-declaration does not count, policy does
  held({ type: "fetch", url: "https://example.com", followRedirects: true, redirectContract: "regate-each-hop-v1" },
    P({ allowedHosts: ["example.com"] }));
  assert.equal(G.evaluate({ type: "fetch", url: "https://example.com", followRedirects: true },
    P({ allowedHosts: ["example.com"], redirectContract: "regate-each-hop-v1" })).decision, "allow");
  assert.notEqual(G.evaluateRedirectHop({ from: "https://example.com", location: "https://example.com/x",
    policy: P({ allowedHosts: ["example.com"] }) }).decision, "allow");
});

test("jarvis-src policy 11-22: encoding, redact, zh key, ReDoS, budget, dataclass, echo", () => {
  assert.equal(G.scanPayload({ text: Buffer.from("4111 1111 1111 1111").toString("base64") }), true);
  assert.equal(G.scanPayload({ text: Buffer.from("+12025550123").toString("base64") }), true);
  assert.equal(G.scanPayload({ text: [B.slice(0, 12), B.slice(12, 24), B.slice(24)] }), true);
  assert.equal(G.scanPayload({ text: ".".repeat(8193) + B }), true);
  assert.ok(!JSON.stringify(G.redact({ text: B })).includes(B));
  assert.ok(!JSON.stringify(G.redact(["sk-", "A".repeat(24)])).includes(S));
  const mn = Array(11).fill("abandon").concat("about").join(",") + " audit@example.test";
  assert.equal(G.containsMnemonic(G.redact(mn)), false);
  assert.equal(G.isSensitiveKey("密\u200b码"), true);
  held({ type: "calculate", params: { ["密\u200b码"]: "demo-coral-pass" } });
  const arr = ["demo"]; arr.map = () => S;
  assert.ok(!JSON.stringify(G.redact(arr)).includes(S));
  const t0 = Date.now();
  G.evaluate({ type: "read_file", path: "/a".repeat(8000) });
  assert.ok(Date.now() - t0 < 2000, "sensitive-path scan must not be quadratic");
  let reads = 0; const wide = { type: "calculate", params: {} };
  for (let i = 0; i < 60000; i++)
    Object.defineProperty(wide.params, "k" + i, { enumerable: true, get() { reads++; return 1; } });
  G.snapshotAction(wide);
  assert.ok(reads <= 50001, `getter reads bounded, got ${reads}`);
  held({ type: "calculate", dataClasses: [7] });
  assert.ok(!JSON.stringify(G.checkResolvedAddresses([S])).includes(S));
  assert.throws(() => G.parseActionJson(`{"${S}":1,"${S}":2}`), (e) => !e.message.includes(S));
  assert.throws(() => G.mergePolicies({ [S]: 1 }), (e) => !e.message.includes(S));
  const store = new G.AllowlistStore(["old.example.test"]);
  assert.throws(() => store.publish([{ toString: () => "outer.example.test" }], { expectedVersion: 0 }));
  held({ type: "calculate" + " ".repeat(503) + "X" });
});

test("jarvis-src gate/approval/audit 1-15", async () => {
  // async log: rejection denies, pending does not allow early
  assert.equal((await G.gate({ type: "calculate" },
    { log: { append: async () => { throw new Error("io"); } } })).decision, "deny");
  let release; const pending = new Promise((r) => { release = r; });
  let settled = false;
  const gp = G.gate({ type: "calculate" }, { log: { append: () => pending } })
    .then((v) => { settled = true; return v; });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(settled, false);
  release({ seq: 1, hash: "a".repeat(64) });
  assert.equal((await gp).decision, "allow");
  // spend hold audited as hold
  const log = new G.AuditLog(null);
  const g = G.createGate({ log, maxSpendUsdPerHour: 0, policy: P({ maxAutoAmountUsd: 10 }) });
  assert.equal((await g.gate({ type: "calculate", params: { amount: 1 } })).decision, "require_approval");
  assert.equal(log.entries.at(-1).decision, "require_approval");
  // commit re-stamps: late commit still counts in the rolling hour
  let t = 0;
  const g2 = G.createGate({ log: new G.AuditLog(null), maxSpendUsdPerHour: 100, now: () => t });
  const r = g2.reserveSpend({ params: { amount: 60 } });
  t = 3_600_001;
  assert.equal(g2.commitSpend(r.id).ok, true);
  assert.equal(g2.stats().spendLastHourUsd, 60);
  // NaN clock recordSpend fails closed
  const g3 = G.createGate({ log: new G.AuditLog(null), now: () => NaN });
  assert.equal(g3.recordSpend({ params: { amount: 5 } }).ok, false);
  // approval config + approver cleaning + bearer case
  assert.throws(() => new G.ApprovalStore({ ttlMs: "1000" }), TypeError);
  assert.throws(() => new G.ApprovalStore({ reserveTtlMs: -1 }), TypeError);
  assert.equal(new G.ApprovalStore({ maxPending: 0 }).maxPending, 0);
  const s = new G.ApprovalStore(); const id = s.request({ type: "purchase" });
  assert.equal(s.approve(id, "\u202e").ok, false);
  const s2 = new G.ApprovalStore(); const id2 = s2.request({ type: "purchase" });
  s2.approve(id2, "bearer SYNTHETIC_APPROVER_TOKEN_0001");
  assert.ok(!JSON.stringify(s2.reserve(id2, { type: "purchase" })).includes("SYNTHETIC_APPROVER_TOKEN"));
  // audit: maxFileBytes, permissions, symlink, anchor sink
  const dir = mkdtempSync(join(tmpdir(), "gk-jarvis-src-"));
  const p = join(dir, "a.jsonl");
  assert.throws(() => new G.AuditLog(p, { maxFileBytes: 1 })
    .append({ action: { type: "calculate" }, decision: "allow" }));
  const p2 = join(dir, "b.jsonl"); writeFileSync(p2, ""); chmodSync(p2, 0o644);
  new G.AuditLog(p2).append({ action: { type: "calculate" }, decision: "allow" });
  assert.equal(statSync(p2).mode & 0o777, 0o600);
  const target = join(dir, "t.txt"); writeFileSync(target, "ORIGINAL\n");
  const link = join(dir, "l.jsonl"); symlinkSync(target, link);
  assert.throws(() => new G.AuditLog(link), /symlink/);
  assert.equal(readFileSync(target, "utf8"), "ORIGINAL\n");
  const ap = join(dir, "anchor.jsonl");
  const oldUmask = process.umask(0o022);
  try { G.fileAnchorSink(ap).put({ entries: 0, head: "0".repeat(64) }); } finally { process.umask(oldUmask); }
  assert.equal(statSync(ap).mode & 0o777, 0o600);
  const alink = join(dir, "alink.jsonl"); symlinkSync(target, alink);
  assert.throws(() => G.fileAnchorSink(alink).put({ entries: 0, head: "0".repeat(64) }), /symlink/);
  // reserve count bound
  const g5 = G.createGate({ log: new G.AuditLog(null) });
  let ok = 0; for (let i = 0; i < 10005; i++) if (g5.reserveSpend({ params: { amount: 1 } }).ok) ok++;
  assert.equal(ok, 10000);
});

test("jarvis-src CLI: install path with spaces still runs (no exit-0 fail-open)", () => {
  const dir = mkdtempSync(join(tmpdir(), "gate keeper-"));
  cpSync(new URL("../src", import.meta.url), join(dir, "src"), { recursive: true });
  let code = 0;
  try {
    execFileSync(process.execPath, [join(dir, "src/gatekeeper.js"), "--stdin"],
      { input: "not json\n", cwd: dir, env: { ...process.env, GATEKEEPER_AUDIT: join(dir, "audit.jsonl") }, stdio: "pipe" });
  } catch (e) { code = e.status; }
  assert.equal(code, 2);
});
