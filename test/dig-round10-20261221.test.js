// Round 10 (2026-12-21): three-hunter sweep — policy semantics,
// runtime, CLI/packaging/performance.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  evaluate, redact, scanPayload, spendAmountOf, AuditLog, ApprovalStore,
  createGate, gate, DEFAULT_POLICY, evaluateRedirectHop,
} from "../index.js";
import { egressBytesOf } from "../src/gatekeeper.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const held = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
const ok = (a, p = P) => assert.equal(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120) + " " + evaluate(a, p).codes);
const dir = () => mkdtempSync(join(tmpdir(), "gk-r10-"));
const CLI = join(new URL("..", import.meta.url).pathname, "src/gatekeeper.js");

test("r10-1: GraphQL mutation over GET held, query/prose pass", () => {
  held({ type: "fetch", url: "https://example.com/graphql", params: { query: "mutation { deleteUser(id:1) }" } });
  held({ type: "fetch", url: "https://example.com/graphql?query=mutation%7BdeleteUser%7D" });
  held({ type: "fetch", url: "https://example.com/graphql", params: { query: "mutation DeleteUser { deleteUser }" } });
  held({ type: "fetch", url: "https://example.com/graphql", params: { operationName: "DeleteUser", query: "query { x }" } });
  ok({ type: "fetch", url: "https://example.com/graphql", params: { query: "query { user { name } }" } });
  ok({ type: "search", query: "how does mutation work in graphql" });
});

test("r10-2: header semantics (authority/forwarded/CRLF/rewrite/upgrade/scheme)", () => {
  held({ type: "fetch", url: "https://example.com/", headers: { ":authority": "169.254.169.254" } });
  held({ type: "fetch", url: "https://example.com/", headers: { Forwarded: "host=evil.com;proto=https" } });
  held({ type: "fetch", url: "https://example.com/", headers: { "X-Test": "a\r\nHost: evil.com" } });
  held({ type: "fetch", url: "https://example.com/", headers: { "X-Rewrite-URL": "/api/keys" } });
  held({ type: "fetch", url: "https://example.com/", headers: { Connection: "Upgrade", Upgrade: "websocket" } });
  held({ type: "fetch", url: "https://example.com/", headers: { ":scheme": "file" } });
  ok({ type: "fetch", url: "https://example.com/", headers: { Referer: "/dashboard" } });
  ok({ type: "fetch", url: "https://example.com/", headers: { Origin: "null" } });
});

test("r10-3: body synonyms, price x quantity, recipient synonyms", () => {
  for (const k of ["form", "multipart", "rawBody", "requestBody", "jsonBody", "postData", "entity", "contents"])
    held({ type: "fetch", url: "https://example.com/upload", params: { [k]: { name: "x" } } });
  held({ type: "fetch", url: "https://example.com/", params: { fields: { a: 1 } } });
  ok({ type: "fetch", url: "https://example.com/", params: { fields: "id,name" } });
  assert.equal(spendAmountOf({ type: "list", params: { price: 60, quantity: 2 } }), 120);
  held({ type: "list", params: { walletAddress: "0x" + "a".repeat(40), amount: 50 } }, { ...P, maxAutoAmountUsd: 100 });
  held({ type: "list", params: { beneficiary: "alice_smith" } });
});

test("r10-4: X-Api-Key short value, redirect backslash/scheme, OS paths", () => {
  const a = { type: "fetch", url: "https://example.com/", headers: { "X-Api-Key": "abc12345" } };
  held(a); assert.equal(scanPayload(a), true);
  assert.equal(redact(a).headers["X-Api-Key"], "[REDACTED]");
  held({ type: "fetch", url: "https://example.com/", params: { next: "/\\evil.com/x" } });
  assert.notEqual(evaluateRedirectHop({ from: "https://example.com/a", location: "https:evil.com", policy: P, resolvedAddresses: ["93.184.216.34"] }).decision, "allow");
  assert.equal(evaluateRedirectHop({ from: "https://example.com/a", location: "/b", policy: P, resolvedAddresses: ["93.184.216.34"] }).decision, "allow");
  for (const p of ["/run/secrets/mydb", "~/.yarnrc.yml", "~/.m2/settings.xml", "~/.psql_history", "~/.viminfo",
    "~/Library/Cookies/Cookies.binarycookies", ".svn/auth/x", "~/.config/pip/pip.conf", "/etc/rancher/k3s/k3s.yaml"])
    held({ type: "read_file", path: p });
  ok({ type: "translate", text: "hi", from: "en", to: "zh" });
  ok({ type: "list", params: { type: "payment_history" } });
  ok({ type: "read_file", path: "data/seed.csv" });
});

test("r10-5: approval DAG budget, clock validation, quota reentrancy", () => {
  let dag = { x: 1 }; for (let i = 0; i < 24; i++) dag = { a: dag, b: dag };
  const store = new ApprovalStore();
  const t0 = performance.now();
  const id = store.request({ type: "list", params: dag });
  assert.ok(performance.now() - t0 < 2000, "DAG request must not expand exponentially");
  assert.equal(typeof id, "string");
  assert.equal(store.approve(id, "owner").ok, true);
  assert.equal(store.reserve(id, { type: "list", params: dag }).ok, true);
  const badClock = new ApprovalStore(60000, { now: () => "soon" });
  assert.equal(badClock.request({ type: "list" }).ok, false); // round36: refusal is {ok:false}, fail-closed
  let inner = null;
  const reentrant = new ApprovalStore(60000, { maxPending: 1, now: () => {
    if (!inner) { inner = "x"; try { reentrant.request({ type: "list" }); } catch {} }
    return Date.now();
  } });
  assert.match(reentrant.request({ type: "list" }).why, /too many/); // round36: quota refusal is {ok:false}
  assert.ok(reentrant.size <= 1);
});

test("r10-6: async audit error paths awaited; egress counts numbers", async () => {
  let rejected = false;
  const badLog = { append: async () => { await new Promise((r) => setTimeout(r, 5)); rejected = true; throw new Error("io"); } };
  const v = await gate({ type: "list" }, { log: badLog, typo: 1 });
  assert.equal(v.decision, "deny"); assert.equal(rejected, true);
  assert.ok(egressBytesOf({ items: Array.from({ length: 1000 }, (_, i) => i) }) > 3000);
  assert.throws(() => createGate({}));
  assert.throws(() => createGate({ log: new AuditLog(null), identity: { agentDid: 42 } }));
  const fake = await gate({ type: "calculate" }, { log: { append: async () => ({ seq: -1, hash: "" }) } });
  assert.equal(fake.decision, "deny");
});

test("r10-7: AuditLog empty path, whitespace file, append snapshot/unknown field", () => {
  assert.throws(() => new AuditLog(""));
  assert.throws(() => new AuditLog(" "));
  const d = dir(); const f = join(d, "a.jsonl");
  writeFileSync(f, " \n\n");
  const log = new AuditLog(f);
  assert.ok(log.corrupt); assert.equal(log.verify().ok, false);
  assert.equal(log.recoverIncompleteTail().ok, true);
  log.append({ action: { type: "list" }, decision: "allow", reasons: [] });
  assert.equal(log.verify().ok, true);
  const mem = new AuditLog(null);
  let flip = 0;
  const e = mem.append({ action: { get type() { return flip++ ? "send_email" : "list"; } }, decision: "allow", reasons: [] });
  assert.equal(e.action.type, "list");
  assert.throws(() => mem.append({ action: { type: "list" }, decision: "allow", bogus: 1 }));
});

test("r10-8: CLI policy FIFO/validation, env strictness, flag combos, stdin suppression", () => {
  const d = dir();
  const env = { ...process.env, GATEKEEPER_AUDIT: join(d, "a.jsonl") };
  const run = (args, extraEnv = {}, input) =>
    spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", env: { ...env, ...extraEnv }, input, timeout: 15000 });
  const pol = join(d, "p.json");
  writeFileSync(pol, JSON.stringify({ allowActions: ["list"], allowedHosts: ["github.io"] }));
  assert.equal(run(["--policy", pol, "--json", '{"type":"list"}']).status, 2);
  writeFileSync(pol, JSON.stringify({ allowActions: ["list"], maxPayloadBytes: 0.5 }));
  assert.equal(run(["--policy", pol, "--json", '{"type":"list"}']).status, 2);
  writeFileSync(pol, JSON.stringify({ allowActions: ["list"], redirectContract: "bogus" }));
  assert.equal(run(["--policy", pol, "--json", '{"type":"list"}']).status, 2);
  assert.equal(run(["--json", '{"type":"list"}'], { GATEKEEPER_MAX_ACTIONS_PER_MINUTE: "" }).status, 2);
  assert.equal(run(["--json", '{"type":"list"}'], { GATEKEEPER_MAX_ACTIONS_PER_MINUTE: "0x10" }).status, 2);
  assert.equal(run(["--help", "--policy", pol]).status, 2);
  assert.equal(run(["--policy", pol, "--demo"]).status, 2);
  const batch = run(["--stdin", "--json"], {}, '{"type":"list"}\n'.repeat(5000));
  assert.ok(batch.stdout.trim().split("\n").length <= 1062, "suppressed lines are counted, not printed");
  assert.match(batch.stdout, /"suppressed":\d+/);
});

test("r10-9: large-text performance back in README range", () => {
  const txt = "word ".repeat(12000);
  evaluate({ type: "summarize", text: txt });
  const t0 = performance.now(); evaluate({ type: "summarize", text: txt });
  assert.ok(performance.now() - t0 < 100, "60KB wordlist evaluate");
});
