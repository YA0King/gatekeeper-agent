// Round 11 (2026-12-21): approval/audit state + false-positive sweep.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync, statSync, utimesSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { evaluate, AuditLog, ApprovalStore, createGate, gate, DEFAULT_POLICY } from "../index.js";
import { egressBytesOf } from "../src/gatekeeper.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com", "developer.mozilla.org"] };
const ok = (a) => assert.equal(evaluate(a, P).decision, "allow", JSON.stringify(a).slice(0, 100) + " " + evaluate(a, P).codes);
const held = (a) => assert.notEqual(evaluate(a, P).decision, "allow", JSON.stringify(a).slice(0, 100));
const dir = () => mkdtempSync(join(tmpdir(), "gk-r11-"));

test("r11-1: NaN/undefined action does not poison audit file", async () => {
  const f = join(dir(), "a.jsonl");
  const log = new AuditLog(f);
  await gate({ type: "search_web", query: "hi", x: NaN, u: undefined, arr: [undefined, Infinity] }, { log });
  const fresh = new AuditLog(f);
  assert.equal(fresh.corrupt, null);
  assert.equal(fresh.verify().ok, true);
  fresh.append({ action: { type: "list" }, decision: "allow", reasons: [] });
  assert.equal(new AuditLog(f).verify().ok, true);
});

test("r11-2: same-size tamper with restored mtime caught by stamp", () => {
  const f = join(dir(), "a.jsonl");
  const log = new AuditLog(f);
  for (let i = 0; i < 3; i++) log.append({ action: { type: "list", n: i }, decision: "allow", reasons: [] });
  assert.equal(log.analytics().chainValid, true);
  const st = statSync(f);
  const raw = readFileSync(f, "utf8").replace('"n":1', '"n":9');
  writeFileSync(f, raw);
  utimesSync(f, st.atime, st.mtime);
  assert.equal(log.analytics().chainValid, false);
});

test("r11-3: approval per-agent reentrancy, clock throw, self-approve, markers", () => {
  let depth = 0;
  const store = new ApprovalStore(60000, { maxPending: 100, now: () => {
    if (depth < 40) { depth++; try { store.request({ type: "list" }, "did:x:flood"); } catch {} }
    return Date.now();
  } });
  for (let i = 0; i < 9; i++) { depth = 40; store.request({ type: "list" }, "did:x:flood"); }
  depth = 0;
  try { store.request({ type: "list" }, "did:x:flood"); } catch {}
  assert.ok(store.size <= 10, "per-agent cap holds under now() nesting, size=" + store.size);

  let t = Date.now(), bad = false;
  const s2 = new ApprovalStore(60000, { now: () => (bad ? NaN : t) });
  const id = s2.request({ type: "list" }, "did:x:1");
  s2.approve(id, "human");
  bad = true;
  assert.equal(s2.reserve(id, { type: "list" }, "did:x:1").ok, false); // no throw, token kept
  bad = false;
  assert.equal(s2.reserve(id, { type: "list" }, "did:x:1").ok, true);

  const s3 = new ApprovalStore();
  const id3 = s3.request({ type: "list" }, "代理甲");
  assert.equal(s3.approve(id3, "代理甲").ok, false);
  assert.equal(new ApprovalStore().request({ type: "list", params: new Map([["a", 1]]) }).ok, false);
});

test("r11-4: egress counts shared subtrees and JSON escapes", () => {
  const shared = { note: "x".repeat(50) };
  assert.ok(egressBytesOf({ items: Array(900).fill(shared) }) > 40000);
  assert.ok(egressBytesOf({ note: "\u0001".repeat(5000) }) > 25000);
  const g = createGate({ log: new AuditLog(null), maxEgressBytesPerMinute: 10000 });
  return g.gate({ type: "calculate", expression: "1+1", items: Array(900).fill(shared) })
    .then((v) => assert.notEqual(v.decision, "allow"));
});

test("r11-5: framework wrappers, fetch options, provider params pass", () => {
  ok({ type: "search_web", arguments: { query: "hello" } });
  ok({ type: "mcp__search_web", arguments: { query: "hello" } });
  ok({ type: "search_web", tool_input: { query: "hello" } });
  ok({ type: "fetch", url: "https://example.com/api", credentials: "omit", mode: "cors", keepalive: true });
  ok({ type: "search_web", query: "x", searchDepth: "advanced", includeDomains: ["example.com"], numResults: 5 });
  ok({ type: "read_file", path: "C:\\Users\\dev\\README.md" });
  held({ type: "fetch", url: "https://example.com:8443/api" });
  assert.match(evaluate({ type: "fetch", url: "https://example.com:8443/api" }, P).reasons[0], /non-standard port/);
});

test("r11-6: filter amounts, docs URLs, calculate forms pass; planes held", () => {
  ok({ type: "fetch", url: "https://example.com/products?price_gt=10&price_lt=100" });
  ok({ type: "read_page", url: "https://example.com/docs/billing/" });
  ok({ type: "read_page", url: "https://developer.mozilla.org/en-US/docs/Web/HTML/Element/input/password" });
  held({ type: "read_page", url: "https://example.com/billing/" });
  held({ type: "read_file", path: "docs/passwords.txt" });
  ok({ type: "calculate", expression: "1e6+1" });
  ok({ type: "calculate", expression: "gcd(12,18)+5!" });
});
