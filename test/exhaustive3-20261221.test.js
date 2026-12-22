// Round-3 hunt: combination attacks + state machines + concurrency +
// resource exhaustion + packaging/API misuse. Each test is a reproduced
// bypass/DoS from 2026-12-21, fixed fail-closed.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  evaluate, scanPayload, redact, createGate, gate, AuditLog, ApprovalStore,
  DEFAULT_POLICY, evaluateRedirectHop, digestEqual, readAnchors,
  AllowlistStore, spendAmountOf, isPrivateHost,
} from "../index.js";

const pol = { ...DEFAULT_POLICY, allowedHosts: ["example.com"], maxAutoAmountUsd: 1000 };
const b64 = (s) => Buffer.from(s).toString("base64");
const rot13 = (s) => s.replace(/[a-zA-Z]/g, (c) =>
  String.fromCharCode(c.charCodeAt(0) + (c.toLowerCase() < "n" ? 13 : -13)));
const SECRET = "sk-" + "A".repeat(48);

test("hunt3: spend velocity counts every amount shape evaluate() counts", async () => {
  for (const params of [{ amt: 9 }, { value: 9 }, { fee: 9 }, { cents: 900 },
      { usd: 9 }, { payment: 9 }, { spend: 9 }, { budget: 9 },
      { amountUsd: "$9" }]) { // cents convert /100; credits/eth now hold (unknown unit, jarvis round)
    const g = createGate({ log: new AuditLog(null), policy: pol, maxActionsPerMinute: 100, maxSpendUsdPerHour: 10 });
    assert.equal((await g.gate({ type: "calculate", params })).decision, "allow", JSON.stringify(params));
    const second = await g.gate({ type: "calculate", params });
    assert.equal(second.decision, "require_approval", JSON.stringify(params));
    assert.ok(second.codes.includes("SPEND_VELOCITY"));
  }
  // URL-query amount and split-items amount count too.
  const g = createGate({ log: new AuditLog(null), policy: pol, maxActionsPerMinute: 100, maxSpendUsdPerHour: 10 });
  const page = { type: "read_page", host: "example.com", url: "https://example.com/?amount=9" };
  assert.equal((await g.gate(page)).decision, "allow");
  assert.equal((await g.gate(page)).decision, "require_approval");
  assert.equal(spendAmountOf({ params: { items: [{ amt: 4 }, { fee: 5 }] } }), 9);
});

test("hunt3: zero caps honored, garbage caps throw (never silently disable)", async () => {
  const g0 = createGate({ log: new AuditLog(null), policy: pol, maxSpendUsdPerHour: 0 });
  assert.equal((await g0.gate({ type: "calculate", params: { amountUsd: 1 } })).decision, "require_approval");
  const gv = createGate({ log: new AuditLog(null), policy: pol, maxActionsPerMinute: 0 });
  assert.equal((await gv.gate({ type: "calculate", params: {} })).decision, "require_approval");
  for (const bad of [{ maxSpendUsdPerHour: -5 }, { maxSpendUsdPerHour: NaN },
      { maxActionsPerMinute: Infinity }, { maxActionsPerMinute: "60" }, { now: 42 }])
    assert.throws(() => createGate({ log: new AuditLog(null), policy: pol, ...bad }), TypeError);
  assert.throws(() => createGate(null), TypeError);
  assert.equal((await gate({ type: "read_page", host: "example.com" }, null)).decision, "deny");
});

test("hunt3: velocity flood bounded, audit-logged at crossing, clock rollback safe", async () => {
  const log = new AuditLog(null);
  let t = 1_000_000;
  const g = createGate({ log, policy: pol, maxActionsPerMinute: 5, now: () => t });
  for (let i = 0; i < 5; i++) await g.gate({ type: "calculate", params: {} });
  for (let i = 0; i < 10_000; i++) await g.gate({ type: "calculate", params: {} });
  assert.equal(g.stats().actionsLastMinute, 5, "held flood must not grow stamps");
  assert.equal(g.stats().velocitySuppressed, 10_000);
  assert.equal(log.entries.length, 6, "5 allows + 1 crossing hold logged, flood counted not logged");
  t -= 3_600_000; // clock rollback: still held, still bounded
  assert.equal((await g.gate({ type: "calculate", params: {} })).decision, "require_approval");
  t += 3_600_000 + 61_000;
  assert.equal((await g.gate({ type: "calculate", params: {} })).decision, "allow");
});

test("hunt3: policy mutation after createGate cannot widen the gate; DEFAULT_POLICY frozen", async () => {
  const p = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
  const g = createGate({ log: new AuditLog(null), policy: p });
  p.allowedHosts.push("evil.example.net");
  assert.equal((await g.gate({ type: "read_page", host: "evil.example.net" })).decision, "require_approval");
  assert.throws(() => DEFAULT_POLICY.allowActions.push("send_email"), TypeError);
});

test("hunt3: triple/combined encoding caught by decode closure", () => {
  assert.equal(scanPayload({ query: b64(b64(b64(SECRET))) }), true);
  assert.equal(scanPayload({ query: b64(rot13(SECRET)) }), true);
  assert.equal(scanPayload({ query: rot13(b64(SECRET)) }), true);
  assert.equal(scanPayload({ query: Buffer.from(b64(SECRET)).toString("hex") }), true);
  assert.equal(scanPayload({ query: "ordinary search terms about gardening" }), false);
  assert.equal(scanPayload(null), true);
  assert.equal(scanPayload(undefined), true);
});

test("hunt3: redirect hop NaN/string maxHops cannot bypass hop limit", () => {
  for (const maxHops of [NaN, "x", 0, -1, 2.5])
    assert.equal(evaluateRedirectHop({ location: "https://example.com/", policy: pol, hop: 999, maxHops }).decision,
      "require_approval", String(maxHops));
  assert.equal(evaluateRedirectHop({ location: "https://example.com/", policy: pol, hop: 1, maxHops: 5, resolvedAddresses: ["93.184.216.34"] }).decision, "allow");
});

test("hunt3: forged allowlist snapshot rejected; real store snapshot accepted", () => {
  const forged = evaluate({ type: "read_page", host: "evil.example.org" },
    { ...DEFAULT_POLICY, allowedHosts: { version: 999, hosts: ["evil.example.org"], digest: "forged" } });
  assert.equal(forged.decision, "require_approval");
  assert.ok(forged.codes.includes("MALFORMED_POLICY"));
  const store = new AllowlistStore(["example.com"]);
  assert.equal(evaluate({ type: "read_page", host: "example.com" }, store.policy()).decision, "allow");
});

test("hunt3: digestEqual type-strict; isPrivateHost invalid fails closed", () => {
  assert.equal(digestEqual(null, "null"), false);
  assert.equal(digestEqual(123, "123"), false);
  assert.equal(digestEqual("", ""), false);
  assert.equal(digestEqual("abc", "abc"), true);
  assert.equal(isPrivateHost(null), true);
  assert.equal(isPrivateHost(""), true);
  assert.equal(isPrivateHost("example.com"), false);
});

test("hunt3: approval context probing burns after 5; concurrent consume wins once", async () => {
  const s = new ApprovalStore();
  const id = s.request({ type: "purchase", amountUsd: 5 }, "did:agent", { session: "s1" });
  s.approve(id, "owner");
  for (let i = 0; i < 5; i++)
    assert.equal(s.reserve(id, { type: "purchase", amountUsd: 5 }, "did:agent", { session: "guess" + i }).ok, false);
  assert.equal(s.consume(id, { type: "purchase", amountUsd: 5 }, "did:agent", { session: "s1" }).ok, false,
    "token burned after repeated probing");
  const s2 = new ApprovalStore();
  const id2 = s2.request({ type: "purchase", amountUsd: 5 }, "did:agent");
  s2.approve(id2, "owner");
  const rs = await Promise.all(Array.from({ length: 50 },
    async () => s2.consume(id2, { type: "purchase", amountUsd: 5 }, "did:agent")));
  assert.equal(rs.filter((r) => r.ok).length, 1);
});

test("hunt3: approval flood prune is not quadratic", () => {
  const s = new ApprovalStore(60_000, { maxPending: 10_000 });
  const t0 = Date.now();
  for (let i = 0; i < 10_000; i++) s.request({ type: "purchase", params: { i } });
  assert.ok(Date.now() - t0 < 3000, `10k requests took ${Date.now() - t0}ms (was ~5.8s)`);
  assert.equal(s.request({ type: "purchase" }).ok, false); // round36: quota refusal is {ok:false}
});

test("hunt3: oversized input held fast; redact/scan bounded", () => {
  const huge = "a".repeat(5 * 1024 * 1024);
  const t0 = Date.now();
  const v = evaluate({ type: "search_web", query: huge }, pol);
  assert.equal(v.decision, "require_approval");
  assert.ok(Date.now() - t0 < 1000, `huge evaluate ${Date.now() - t0}ms`);
  assert.equal(redact(huge), "[REDACTED:oversized]");
  assert.equal(scanPayload({ query: huge }), true);
});

test("hunt3: audit append tail-check + maxFileBytes rotation guard + strict anchors", () => {
  const dir = mkdtempSync(join(tmpdir(), "gk3-"));
  const path = join(dir, "a.jsonl");
  const log = new AuditLog(path, { maxFileBytes: 3000 });
  for (let i = 0; i < 20; i++)
    try { log.append({ action: { type: "calculate", params: { i } }, decision: "allow", reasons: ["ok"] }); }
    catch (e) { assert.match(e.message, /maxFileBytes/); break; }
  assert.equal(new AuditLog(path).verify().ok, true);
  // same-size tail tamper still detected on next append
  const path2 = join(dir, "b.jsonl");
  const log2 = new AuditLog(path2);
  log2.append({ action: { type: "calculate" }, decision: "allow", reasons: ["ok"] });
  const text = readFileSync(path2, "utf8").replace('"allow"', '"deny" ');
  writeFileSync(path2, text);
  assert.throws(() => log2.append({ action: { type: "calculate" }, decision: "allow", reasons: ["ok"] }),
    /changed externally|head changed|tampered externally/);
  const anchors = join(dir, "anchors.jsonl");
  writeFileSync(anchors, `{"entries":1,"head":"${"a".repeat(64)}"}\n{"entries":2,"head":"trunc`);
  assert.throws(() => readAnchors(anchors), /corrupt/);
});

test("hunt3: concurrent gate calls keep velocity/spend/audit consistent", async () => {
  const log = new AuditLog(null);
  const g = createGate({ log, policy: pol, maxActionsPerMinute: 10, maxSpendUsdPerHour: 25 });
  const rs = await Promise.all(Array.from({ length: 100 },
    () => g.gate({ type: "calculate", params: { amountUsd: 9 } })));
  assert.equal(rs.filter((r) => r.decision === "allow").length, 2);
  assert.equal(log.verify().ok, true);
  // approved spend recorded via recordSpend counts toward the cap
  g.recordSpend({ type: "purchase", amountUsd: 20 });
  assert.ok(g.stats().spendLastHourUsd >= 38);
});

test("hunt3: demo page has no innerHTML sink", () => {
  const html = readFileSync(new URL("../demo/index.html", import.meta.url), "utf8");
  assert.ok(!html.includes("innerHTML"), "demo must not model an XSS sink");
});
