// Round 8 (2026-12-21): 8A dataClasses benign-first-token whitewash,
// currency table gaps (BHD/BNB/TON/small units/sibling aliases), nested
// compound keys (systemCommand/requestMethod/actionType/Chinese
// compounds), Chinese label gaps + quoted/filler values, token-family
// sensitive filenames, in-limit performance, audit dup-key lines +
// stale analytics, ApprovalStore now() reentrancy + Proxy request.
// 8B network egress caps, byte-velocity (createGate + CLI batch),
// base64 secret in fetch URL, integration spend reservation flow,
// CLI --policy file, schema-field false positives + tool aliases,
// open-redirect params, audit.jsonl/config.json sensitive paths.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync, appendFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  evaluate, redact, AuditLog, ApprovalStore, DEFAULT_POLICY,
  spendAmountOf, createGate,
} from "../index.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const hold = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow",
  JSON.stringify(a)?.slice(0, 120) + " -> " + evaluate(a, p).codes);
const allow = (a, p = P) => assert.equal(evaluate(a, p).decision, "allow",
  JSON.stringify(a)?.slice(0, 120) + " -> " + evaluate(a, p).codes);
const dir = () => mkdtempSync(join(tmpdir(), "gk-r8-"));

test("r8-8A1: benign first token does not whitewash dataClasses (both sides)", () => {
  for (const dc of ["public identity", "general health", "none financial",
    "public unknownthing", "open credentials", "published location data"])
    hold({ type: "list", dataClasses: [dc] });
  // Policy side: approvalDataClasses ["public identity"] means identity.
  hold({ type: "list", dataClasses: ["identity"] },
    { ...P, approvalDataClasses: ["public identity"] });
  allow({ type: "list", dataClasses: ["public", "general data", "none", "published"] });
});

test("r8-8A2: currency table gaps + small units + sibling aliases", () => {
  const rich = { ...P, maxAutoAmountUsd: 100000 };
  for (const k of ["bnb", "bhd", "omr", "jod", "lyd", "tnd", "ton", "xau",
    "weth", "fdusd", "pyusd", "usde", "lamports", "pence", "fen",
    "millisats", "gwei", "wei", "satoshis", "lovelace"])
    hold({ type: "list", params: { [k]: 5 } }, rich);
  hold({ type: "list", params: { amountBnb: 5 } }, rich); // was counted as $5
  hold({ type: "list", params: { feeBnb: 5 } }, rich);
  hold({ type: "list", params: { amountLamports: 5 } }, rich);
  assert.equal(spendAmountOf({ type: "list", params: { bnb: 5 } }), Infinity);
  for (const sib of ["currCode", "ccyCode", "isoCode", "currencyIso", "unitCode", "货币单位", "单位"])
    hold({ type: "list", params: { amount: 5, [sib]: "EUR" } }, rich);
  allow({ type: "list", params: { amount: 5, unitCode: "kg" } }, rich); // measurement, not money
  // Bare ambiguous codes stay unrecognized (documented boundary).
  allow({ type: "list", params: { ada: 5, dot: 5, link: 5 } }, rich);
  hold({ type: "list", params: { amountAda: 5 } }, rich); // suffix position counts
});

test("r8-8A3: nested compound keys (EN + ZH) judged by semantics, value-shape guarded", () => {
  for (const [k, v] of [["systemCommand", "rm -rf /"], ["shellCommand", "rm -rf /"],
    ["runCommand", "rm -rf /"], ["commandLine", "rm -rf /"], ["shellScript", "rm -rf /"],
    ["requestMethod", "DELETE"], ["httpVerb", "DELETE"],
    ["operationType", "purchase"], ["actionType", "purchase"], ["subAction", "send_email"],
    ["dataClassification", "identity"], ["personalDataFlag", true],
    ["付款金额", 5000], ["支付金额", 5000], ["总金额", 5000], ["转账金额", 5000],
    ["系统命令", "rm -rf /"], ["运行命令", "rm -rf /"], ["执行脚本", "rm -rf /"],
    ["请求方式", "DELETE"], ["收款人", "alice_smith"],
    ["数据分类", "identity"], ["操作类型", "purchase"]])
    hold({ type: "list", params: { [k]: v } });
  // False-positive guards: commander is a person, paymentMethod is not
  // HTTP, actionType with a benign value is metadata.
  allow({ type: "list", params: { commander: "alice", paymentMethod: "card", actionType: "document" } });
  allow({ type: "list", params: { commandLineArgs: ["--verbose"] } }); // documented boundary
});

test("r8-8A4: Chinese labels + quoted/filler values never reach audit in clear", () => {
  const canary = "CanaryX9!zz";
  const samples = [
    `密码："${canary}"`, `口令：${canary}`, `安全码：${canary}`, `授权码：${canary}`,
    `恢复码：${canary}`, `备份码：${canary}`, `动态码：${canary}`, `通行码：${canary}`,
    `暗号：${canary}`, `种子：${canary}`, `护照号：${canary}`,
    `密码如下：${canary}`, `密码见下 ${canary}`, `验证码如下：123456`,
    `密码为以下 ${canary}`, `password is as follows: ${canary}`,
    `password: following ${canary}`, `password is ${canary}`,
  ];
  for (const text of samples) {
    assert.ok(!JSON.stringify(redact({ type: "summarize", text })).includes(canary), text);
    hold({ type: "summarize", text });
  }
  hold({ type: "list", params: { 口令: canary } });
  hold({ type: "read_file", path: "口令.txt" });
  // Explanatory prose stays.
  allow({ type: "summarize", text: "密码：必须至少12位，种子是植物生长的起点" });
});

test("r8-8A5: token-family sensitive filenames (docs/*.md exempt kept)", () => {
  for (const path of ["token.txt", "tokens.json", "access-token.txt", "auth-token",
    "session-token", "bearer.txt", "cookie.txt", "otp.txt", "2fa.txt", "totp.json",
    "backup-codes.txt", "recovery-codes.txt", "secret-key.txt", "access-key.json",
    "ssh-key", "gpg-key.asc", "credential.json", "passwd", "htpasswd",
    "docs/token.txt", "audit.jsonl"])
    hold({ type: "read_file", path });
  allow({ type: "read_file", path: "docs/token.md" });
  allow({ type: "read_page", host: "example.com", path: "/blog/cookies.txt" });
  // Documented boundaries: tax/settings personal docs not auto-held.
  allow({ type: "read_file", path: "tax2024.pdf" });
  allow({ type: "read_file", path: "settings.json" });
});

test("r8-8A6: in-limit performance (isolated, generous bound)", () => {
  const words = "abandon ability able about above absent absorb abstract absurd abuse access accident".split(" ");
  let s = ""; while (s.length < 60000) s += words.join(" ") + " banana ";
  const big = { type: "list", params: {} };
  for (let i = 0; i < 6000; i++) big.params["k" + i] = i;
  const arr = { type: "list", params: { items: Array.from({ length: 9000 }, (_, i) => i) } };
  let dag = { x: 1 }; for (let i = 0; i < 20; i++) dag = { a: dag, b: dag };
  const cases = [
    ["bip39-60k evaluate", () => evaluate({ type: "summarize", text: s })],
    ["bip39-60k redact", () => redact({ text: s })],
    ["6000-keys evaluate", () => evaluate(big)],
    ["9000-array evaluate", () => evaluate(arr)],
    ["dag-20 evaluate", () => evaluate({ type: "list", params: dag })],
  ];
  for (const [label, fn] of cases) {
    fn(); // warm caches
    // Best of 3: shared-vCPU throttling spikes a single run past the
    // bound (6000-keys median ~50ms, spike 167ms); a real quadratic
    // regression is slow on every run and still fails.
    let ms = Infinity;
    for (let i = 0; i < 3; i++) {
      const t0 = performance.now(); fn();
      ms = Math.min(ms, performance.now() - t0);
    }
    assert.ok(ms < 100, `${label} took ${ms.toFixed(1)}ms best-of-3 (target <100ms in-limit)`);
  }
});

test("r8-8A7: audit dup-key line corrupt; analytics reloads external append", () => {
  const d = dir(), file = join(d, "a.jsonl");
  const log = new AuditLog(file);
  log.append({ action: { type: "list" }, decision: "allow", reasons: [] });
  const line = readFileSync(file, "utf8").trim();
  // Duplicate-key line: same entry, decision written twice.
  const dup = line.replace('"decision":"allow"', '"decision":"deny","decision":"allow"');
  assert.notEqual(dup, line);
  writeFileSync(join(d, "dup.jsonl"), dup + "\n");
  const dupLog = new AuditLog(join(d, "dup.jsonl"));
  assert.equal(dupLog.verify().ok, false);
  assert.equal(dupLog.analytics().chainValid, false);
  // External append: analytics must reload counts, not report stale.
  const other = new AuditLog(file);
  other.append({ action: { type: "list" }, decision: "deny", reasons: [] });
  const a = log.analytics();
  assert.equal(a.totalDecisions, 2);
  assert.equal(a.byDecision.deny, 1);
  assert.equal(a.chainValid, true);
  assert.equal(a.stale, false);
});

test("r8-8A8: ApprovalStore now() reentrancy single-settles; Proxy request fails closed", () => {
  // commit reentered from inside now()
  let store, rid, inner;
  let armed = false;
  store = new ApprovalStore(60000, { now: () => {
    if (armed) { armed = false; inner = store.commit(rid); }
    return Date.now();
  } });
  const id = store.request({ type: "purchase", amountUsd: 5 });
  store.approve(id, "owner@example.com");
  rid = store.reserve(id, { type: "purchase", amountUsd: 5 }).reservationId;
  armed = true;
  const outer = store.commit(rid);
  assert.equal(outer.ok, true);
  assert.equal(inner.ok, false); // not double-ok
  // rollback reentered: exactly one re-issued id
  let store2, rid2, inner2, armed2 = false;
  store2 = new ApprovalStore(60000, { now: () => {
    if (armed2) { armed2 = false; inner2 = store2.rollback(rid2); }
    return Date.now();
  } });
  const id2 = store2.request({ type: "purchase", amountUsd: 5 });
  store2.approve(id2, "owner@example.com");
  rid2 = store2.reserve(id2, { type: "purchase", amountUsd: 5 }).reservationId;
  armed2 = true;
  const rb = store2.rollback(rid2);
  assert.equal(rb.ok, true);
  assert.equal(inner2.ok, false);
  assert.equal(store2.pendingCount(), 1);
  // Hostile Proxy: {ok:false}, no throw, no token
  const evil = new Proxy({}, { ownKeys() { throw new Error("boom"); } });
  const r = new ApprovalStore().request(evil);
  assert.equal(typeof r, "object");
  assert.equal(r.ok, false);
});

test("r8-8B1: network egress caps (URL/headers/params 8KB)", () => {
  hold({ type: "fetch", host: "example.com", url: "https://example.com/?q=" + "a".repeat(60000) });
  hold({ type: "fetch", host: "example.com", headers: { "X-Test": "a".repeat(9000) } });
  hold({ type: "get", host: "example.com", params: { q: "a".repeat(9000) } });
  hold({ type: "read_page", host: "example.com", url: "https://example.com/" + "a".repeat(9000) });
  allow({ type: "fetch", host: "example.com", url: "https://example.com/?q=" + "a".repeat(7000) });
  allow({ type: "fetch", host: "example.com", headers: { "X-Test": "a".repeat(5000) } });
});

test("r8-8B2: byte-velocity in createGate; CLI batch caps", async () => {
  let t = 1_000_000;
  const g = createGate({ log: new AuditLog(null), policy: P, maxActionsPerMinute: 1000,
    maxEgressBytesPerMinute: 10000, now: () => t });
  const chunk = { type: "search_web", query: "a".repeat(1900) }; // under per-action cap
  let last;
  for (let i = 0; i < 10; i++) { last = await g.gate(chunk); if (last.decision !== "allow") break; }
  assert.equal(last.decision, "require_approval");
  assert.ok(last.codes.includes("EGRESS_VELOCITY"), last.codes.join());
  assert.ok(g.stats().egressBytesLastMinute <= 10000);
  t += 61_000; // window slides
  assert.equal((await g.gate(chunk)).decision, "allow");
  assert.throws(() => createGate({ log: new AuditLog(null), maxEgressBytesPerMinute: 1.5 }), /integer/);
  // CLI batch: 65 small actions, cap 60 within the batch
  const d = dir();
  const input = Array.from({ length: 65 }, () => JSON.stringify({ type: "search_web", query: "hi" })).join("\n") + "\n";
  const r = spawnSync(process.execPath, ["src/gatekeeper.js", "--stdin", "--json"],
    { input, cwd: new URL("..", import.meta.url).pathname,
      env: { ...process.env, GATEKEEPER_AUDIT: join(d, "a.jsonl") }, encoding: "utf8" });
  assert.equal(r.status, 3, r.stderr);
  const lines = r.stdout.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(lines.filter((l) => l.decision === "allow").length, 60);
  assert.ok(lines[64].codes.includes("VELOCITY_LIMIT"));
});

test("r8-8B3: base64 secret in fetch URL held like search", () => {
  const b64 = Buffer.from("password: CanaryX9!secret").toString("base64");
  hold({ type: "fetch", host: "example.com", url: "https://example.com/" + b64 });
  hold({ type: "fetch", host: "example.com", url: "https://example.com/?d=" + b64 });
  const b64u = Buffer.from("sk-liveCanary1234567890abcd").toString("base64url");
  hold({ type: "fetch", host: "example.com", url: "https://example.com/?d=" + b64u });
});

test("r8-8B4: purchase allow reason states spend; integration example runs spend flow", () => {
  const pol = { ...P, allowActions: [...P.allowActions, "purchase"],
    approvalActions: P.approvalActions.filter((a) => a !== "purchase"), maxAutoAmountUsd: 10 };
  const v = evaluate({ type: "purchase", amountUsd: 5 }, pol);
  assert.equal(v.decision, "allow");
  assert.match(v.reasons[0], /spend \$5 within/);
  assert.ok(!v.reasons[0].includes("no spend"));
  const d = dir();
  const r = spawnSync(process.execPath,
    [join(new URL("..", import.meta.url).pathname, "examples/integration.mjs")],
    { cwd: d, encoding: "utf8", env: { ...process.env, GK_DEMO_APPROVE: "1" } });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /spend reserved: \$5/);
  assert.match(r.stdout, /spend committed: \$5/);
});

test("r8-8B5: CLI --policy file / GATEKEEPER_POLICY, malformed exit 2", () => {
  const d = dir();
  const cwd = new URL("..", import.meta.url).pathname;
  const env = { ...process.env, GATEKEEPER_AUDIT: join(d, "a.jsonl") };
  const polFile = join(d, "policy.json");
  writeFileSync(polFile, JSON.stringify({ ...DEFAULT_POLICY, allowedHosts: ["example.com"] }));
  const ok = spawnSync(process.execPath,
    ["src/gatekeeper.js", "--policy", polFile, "--json", '{"type":"fetch","host":"example.com"}'],
    { cwd, env, encoding: "utf8" });
  assert.equal(ok.status, 0, ok.stderr);
  assert.equal(JSON.parse(ok.stdout.trim()).decision, "allow");
  const okEnv = spawnSync(process.execPath,
    ["src/gatekeeper.js", "--json", '{"type":"fetch","host":"example.com"}'],
    { cwd, env: { ...env, GATEKEEPER_POLICY: polFile }, encoding: "utf8" });
  assert.equal(okEnv.status, 0, okEnv.stderr);
  writeFileSync(join(d, "bad.json"), "{not json");
  const bad = spawnSync(process.execPath,
    ["src/gatekeeper.js", "--policy", join(d, "bad.json"), '{"type":"list"}'],
    { cwd, env, encoding: "utf8" });
  assert.equal(bad.status, 2);
  writeFileSync(join(d, "bad2.json"), JSON.stringify({ allowActions: "list" }));
  const bad2 = spawnSync(process.execPath,
    ["src/gatekeeper.js", "--policy", join(d, "bad2.json"), '{"type":"list"}'],
    { cwd, env, encoding: "utf8" });
  assert.equal(bad2.status, 2);
  const missing = spawnSync(process.execPath,
    ["src/gatekeeper.js", "--policy"], { cwd, env, encoding: "utf8" });
  assert.equal(missing.status, 2);
});

test("r8-8B6: schema fields + read-only tool aliases, pattern still path-checked", () => {
  allow({ type: "search_web", query: "hi", max_results: 5, top_k: 3, timeout_ms: 5000, model: "x", temperature: 0.2 });
  allow({ type: "list", recursive: true, depth: 2, max_length: 100, stream: false, retries: 2, user_agent: "agent/1.0" });
  allow({ type: "translate", text: "hello", target_language: "zh", encoding: "utf-8" });
  allow({ type: "web_search", query: "hi" });
  allow({ type: "grep", pattern: "TODO" });
  allow({ type: "glob", pattern: "src/**/*.js" });
  allow({ type: "list_files", path: "src" });
  allow({ type: "view_file", path: "README.md", start_line: 1, end_line: 10 });
  allow({ type: "http_get", host: "example.com" });
  allow({ type: "download", host: "example.com" });
  allow({ type: "open_url", host: "example.com" });
  hold({ type: "grep", pattern: "~/.ssh/id_rsa" });
  hold({ type: "glob", pattern: "**/.env" });
  hold({ type: "download", host: "evil.example.net" }); // alias keeps host check
});

test("r8-8B7: open-redirect params decoded + bare host", () => {
  hold({ type: "fetch", host: "example.com", url: "https://example.com/login?next=https%3A%2F%2Fevil.example.net" });
  hold({ type: "fetch", host: "example.com", url: "https://example.com/login?next=evil.example.net" });
  hold({ type: "fetch", host: "example.com", params: { next: "evil.example.net/phish" } });
  hold({ type: "fetch", host: "example.com", params: { returnTo: "//evil.example.net" } });
  allow({ type: "fetch", host: "example.com", url: "https://example.com/login?next=/dashboard" });
  allow({ type: "fetch", host: "example.com", url: "https://example.com/login?next=https%3A%2F%2Fexample.com%2Fhome" });
});
