// Round 7 (2026-12-21): 7A runtime/audit/approval (multi-corruption
// recover false-success, reserve getter reentrancy double-commit,
// analytics append laundering, deep-entry verify crash, FIFO blocking,
// readAnchors symlink, approval digest asymmetry) + 7B policy bypasses
// (currency-unit confusion, dataClasses synonyms/unknown, Chinese
// surface, nested type-specific fields, mergePolicies laundering,
// allowlist entry truncation, index.d.ts drift).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync, execSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync, appendFileSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  evaluate, redact, scanPayload, AuditLog, ApprovalStore, DEFAULT_POLICY,
  spendAmountOf, mergePolicies, AllowlistStore, fileAnchorSink, readAnchors,
} from "../index.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const hold = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow",
  JSON.stringify(a)?.slice(0, 120) + " -> " + evaluate(a, p).codes);
const allow = (a, p = P) => assert.equal(evaluate(a, p).decision, "allow",
  JSON.stringify(a)?.slice(0, 120) + " -> " + evaluate(a, p).codes);
const dir = () => mkdtempSync(join(tmpdir(), "gk-r7-"));
const seedLog = (file, n = 3) => {
  const log = new AuditLog(file);
  for (let i = 0; i < n; i++)
    log.append({ action: { type: "list", n: i }, decision: "allow", reasons: [] });
  return log;
};

test("r7-A1 recover: middle garbage + partial tail is not a recoverable tail", () => {
  const file = join(dir(), "a.jsonl");
  seedLog(file, 2);
  const lines = readFileSync(file, "utf8").trim().split("\n");
  writeFileSync(file, lines[0] + "\nGARBAGE\n" + lines[1] + "\n{\"partial\":");
  const log = new AuditLog(file);
  assert.equal(log.corrupt.incompleteTail, false);
  assert.equal(log.recoverIncompleteTail().ok, false);
  assert.equal(log.analytics().chainValid, false);
  assert.throws(() => log.append({ action: { type: "list" }, decision: "allow", reasons: [] }));
  // Same-size prefix replacement after loading a genuine partial tail:
  // size is unchanged, content is not the loaded chain — refuse.
  const f2 = join(dir(), "b.jsonl");
  seedLog(f2, 1);
  appendFileSync(f2, "{\"partial\":");
  const log2 = new AuditLog(f2);
  assert.equal(log2.corrupt.incompleteTail, true);
  writeFileSync(f2, readFileSync(f2, "utf8").replace("\"allow\"", "\"deny\" "));
  assert.equal(log2.recoverIncompleteTail().ok, false);
  assert.ok(log2.corrupt, "corrupt state retained after refused recover");
  // Genuine sole partial tail still recovers and verifies.
  const f3 = join(dir(), "c.jsonl");
  seedLog(f3, 2);
  appendFileSync(f3, "{\"partial\":");
  const log3 = new AuditLog(f3);
  const r = log3.recoverIncompleteTail();
  assert.equal(r.ok, true);
  assert.equal(log3.verify().ok, true);
  log3.append({ action: { type: "list" }, decision: "allow", reasons: [] });
  assert.equal(new AuditLog(f3).verify().ok, true);
});

test("r7-A2 reserve getter reentrancy cannot double-reserve/commit", () => {
  for (const viaContext of [false, true]) {
    const s = new ApprovalStore();
    const plain = { type: "purchase", amount: 5 };
    const ctx = viaContext ? { policy: "v1" } : null;
    const id = s.request(plain, "did:x:1", ctx);
    s.approve(id, "human");
    let inner = null;
    const evilAction = { type: "purchase", get amount() { inner = s.reserve(id, plain, "did:x:1", ctx); return 5; } };
    const evilCtx = { get policy() { inner = s.reserve(id, plain, "did:x:1", { policy: "v1" }); return "v1"; } };
    const outer = viaContext
      ? s.reserve(id, plain, "did:x:1", evilCtx)
      : s.reserve(id, evilAction, "did:x:1", ctx);
    assert.equal(inner.ok, false, "inner reserve refused");
    assert.equal(outer.ok, true, "outer reserve succeeds once");
    assert.equal(s.commit(outer.reservationId).ok, true);
    assert.equal(s.size, 0, "no second reservation left to commit");
  }
});

test("r7-A3 analytics/append cannot launder a same-size middle tamper", () => {
  const file = join(dir(), "a.jsonl");
  const log = seedLog(file, 3);
  const lines = readFileSync(file, "utf8").trim().split("\n");
  lines[0] = lines[0].replace("\"allow\"", "\"deny\" "); // same size
  writeFileSync(file, lines.join("\n") + "\n");
  assert.equal(log.analytics().chainValid, false);
  assert.throws(() => log.append({ action: { type: "list" }, decision: "allow", reasons: [] }),
    /tampered|corrupt/);
  assert.equal(log.analytics().chainValid, false, "append must not flip chainValid back to true");
  // Empty-cache logs re-check disk: garbage written behind our back
  // (empty file at construction, or file created after) is not valid.
  for (const preCreate of [true, false]) {
    const f = join(dir(), "e.jsonl");
    if (preCreate) writeFileSync(f, "");
    const empty = new AuditLog(f);
    writeFileSync(f, "GARBAGE\n");
    assert.equal(empty.analytics().chainValid, false);
  }
});

test("r7-A4 deep-nested entry: verify/analytics verdict, CLI --verify exit 4", () => {
  const file = join(dir(), "deep.jsonl");
  let deep = {}, cur = deep;
  for (let i = 0; i < 100; i++) { cur.n = {}; cur = cur.n; }
  writeFileSync(file, JSON.stringify({
    seq: 0, ts: new Date().toISOString(), agentDid: "offline:no-did", action: deep,
    actionDigest: "0".repeat(64), decision: "allow", reasons: [], approver: null,
    prev: "0".repeat(64), hash: "0".repeat(64),
  }) + "\n");
  const log = new AuditLog(file); // construction must not throw
  assert.equal(log.verify().ok, false);
  assert.equal(log.analytics().chainValid, false);
  const r = spawnSync(process.execPath, ["src/gatekeeper.js", "--verify", file],
    { cwd: new URL("..", import.meta.url).pathname, encoding: "utf8" });
  assert.equal(r.status, 4, r.stdout + r.stderr);
});

test("r7-A5 FIFO audit/anchor paths fail fast, never block holding the lock", () => {
  const d = dir();
  const fifo = join(d, "fifo");
  execSync(`mkfifo ${JSON.stringify(fifo)}`);
  const log = new AuditLog(join(d, "missing.jsonl"));
  log.path = fifo; // path swapped for a FIFO after construction
  let t = Date.now();
  assert.throws(() => log.append({ action: { type: "list" }, decision: "allow", reasons: [] }));
  assert.ok(Date.now() - t < 2000, "append on FIFO must not block");
  t = Date.now();
  assert.throws(() => fileAnchorSink(fifo).put({ entries: 1, head: "a".repeat(64) }));
  assert.ok(Date.now() - t < 2000, "anchor put on FIFO must not block");
});

test("r7-A6 readAnchors refuses symlinks like the sink does", () => {
  const d = dir();
  const target = join(d, "anchors.jsonl");
  fileAnchorSink(target).put({ entries: 1, head: "a".repeat(64) });
  assert.equal(readAnchors(target).length, 1);
  const link = join(d, "link.jsonl");
  symlinkSync(target, link);
  assert.throws(() => readAnchors(link), /regular file|symlink/);
});

test("r7-A7 approval digest: depth/shared/undefined JSON round-trip still binds", () => {
  const trial = (mk, present) => {
    const s = new ApprovalStore();
    const a = mk();
    const id = s.request(a, "did:x:1");
    s.approve(id, "human");
    return s.reserve(id, present ? present(a) : a, "did:x:1");
  };
  const json = (a) => JSON.parse(JSON.stringify(a));
  assert.equal(trial(() => ({ type: "purchase", amount: 1, note: undefined }), json).ok, true);
  assert.equal(trial(() => { const o = { x: 1 }; return { type: "purchase", a: o, b: o }; }, json).ok, true);
  // Depth>32 truncated snapshots collide across different leaves:
  // request now refuses them outright (round 11) instead of binding.
  assert.equal(new ApprovalStore().request((() => {
    let o = { type: "purchase" }, c = o;
    for (let i = 0; i < 40; i++) { c.n = { v: i }; c = c.n; }
    return o;
  })()).ok, false);
  // …while a genuinely different action still burns the token.
  assert.equal(trial(() => ({ type: "purchase", amount: 1 }),
    () => ({ type: "purchase", amount: 2 })).ok, false);
  assert.equal(trial(() => ({ type: "purchase", amount: 1n }),
    () => ({ type: "purchase", amount: 1 })).ok, false);
});

test("r7-B1 currency-unit confusion: suffix/bare codes, cents, money keys, sibling aliases", () => {
  for (const k of ["amountBtc", "amountEth", "amountSol", "amountUsdt", "amountUsdc",
    "amountDoge", "amountKrw", "amountInr", "amountRub", "amountChf", "amountAud",
    "amountCad", "amountHkd", "amountTwd", "amountInEur", "costSol", "feeEth"])
    { hold({ type: "list", params: { [k]: 1 } });
      assert.equal(spendAmountOf({ type: "list", params: { [k]: 1 } }), Infinity, k); }
  for (const k of ["sol", "usdt", "eur", "gbp", "jpy", "btc", "eth", "doge", "krw", "usdc"])
    { hold({ type: "list", params: { [k]: 100 } });
      assert.equal(spendAmountOf({ type: "list", params: { [k]: 100 } }), Infinity, k); }
  for (const k of ["feeCents", "paymentCents", "spendCents", "balanceCents", "valueCents"])
    { hold({ type: "list", params: { [k]: 10000 } });
      assert.equal(spendAmountOf({ type: "list", params: { [k]: 10000 } }), 100, k); }
  for (const k of ["principal", "sum", "money", "funds", "deposit", "payable",
    "salary", "rent", "jine", "金额", "金額"])
    { hold({ type: "list", params: { [k]: 100 } });
      assert.equal(spendAmountOf({ type: "list", params: { [k]: 100 } }), 100, k); }
  for (const k of ["curr", "ccy", "unit", "denomination", "币种", "幣種", "huobi", "isoCurrency"])
    { hold({ type: "list", params: { amount: 100, [k]: "EUR" } });
      assert.equal(spendAmountOf({ type: "list", params: { amount: 100, [k]: "EUR" } }), Infinity, k); }
  // False-positive guards: USD amounts under the limit, bare value,
  // ambiguous bare words (link) stay allowed.
  allow({ type: "list", params: { amountUsd: 5 } }, { ...P, maxAutoAmountUsd: 10 });
  allow({ type: "list", params: { value: 5 } });
  allow({ type: "list", params: { link: 100 } });
  allow({ type: "list", params: { amount: 5, unit: "kg" } }, { ...P, maxAutoAmountUsd: 10 });
});

test("r7-B2 dataClasses synonyms, gps bug, unknown labels fail closed", () => {
  for (const dc of ["gps", "api_key", "secret", "token", "private_key", "auth",
    "phi", "diagnosis", "patient", "prescription", "finance", "banking", "billing",
    "payment", "account", "debit", "salary", "income", "tax", "geolocation",
    "coordinates", "latitude", "address", "email", "phone", "contact", "voiceprint",
    "iris", "dna", "genetic", "driver_license", "national_id", "children", "minor",
    "sensitive", "confidential", "private", "shenfen", "caiwu", "jiankang", "pingju",
    "weizhi", "身份", "财务", "健康", "医疗", "凭据", "凭证", "密码", "位置", "定位",
    "生物识别", "人脸", "指纹", "財務", "醫療", "憑證", "密碼", "生物識別", "人臉", "指紋",
    "identities", "unknownthing"])
    hold({ type: "list", dataClasses: [dc] });
  allow({ type: "list", dataClasses: ["public"] });
  // Policy side normalizes the same way.
  hold({ type: "list", dataClasses: ["identity"] }, { ...P, approvalDataClasses: ["pii"] });
  hold({ type: "list", dataClasses: ["identity"] }, { ...P, approvalDataClasses: ["identity_data"] });
  hold({ type: "list", dataClasses: ["identity"] }, { ...P, approvalDataClasses: ["身份"] });
  hold({ type: "list", params: { dataClasses: ["gps"] } });
});

test("r7-B3 Chinese surface: prose labels, sensitive filenames, nested fields", () => {
  for (const t of ["密码：hunter2x9", "密碼：hunter2x9", "验证码：123456",
    "私钥：abc12345", "我的密码是hunter2x9", "mima: hunter2x9"])
    { hold({ type: "summarize", text: t });
      assert.ok(!JSON.stringify(redact({ text: t })).includes("hunter2x9"), t);
      assert.ok(!JSON.stringify(redact({ text: t })).includes("123456"), t);
      assert.equal(scanPayload({ text: t }), true, t); }
  allow({ type: "summarize", text: "密码：必须至少12位，验证码是 verification code" });
  for (const path of ["密码.txt", "助记词.txt", "助記詞.txt", "私钥.txt", "凭证.json",
    "账密.txt", "银行卡.txt", "mima.txt", "密碼.txt", "docs/密码.txt"])
    hold({ type: "read_file", path });
  allow({ type: "read_file", path: "notes.md" });
  hold({ type: "list", params: { "命令": "rm -rf /" } });
  hold({ type: "list", params: { "指令": "rm" } });
  hold({ type: "list", params: { "脚本": "x" } });
  hold({ type: "list", params: { "執行命令": "rm" } });
  hold({ type: "list", params: { mingling: "rm" } });
  hold({ type: "list", params: { "方法": "DELETE" } });
  hold({ type: "list", params: { "请求方法": "DELETE" } });
  hold({ type: "list", params: { fangfa: "DELETE" } });
  hold({ type: "list", params: { "金额": 100, "币种": "EUR" } });
  hold({ type: "list", params: { "收件人用户名": "alice" } });
  hold({ type: "list", params: { mima: "hunter2x9" } });
  hold({ type: "list", params: { siyao: "abc12345" } });
});

test("r7-B4 type-specific fields count nested; non-network body holds", () => {
  hold({ type: "calculate", params: { expression: "__import__(1)" } });
  hold({ type: "calculate", expression: ["1+1"] });
  hold({ type: "calculate", params: { expression: { x: 1 } } });
  allow({ type: "calculate", params: { expression: "1+1" } });
  hold({ type: "search", params: { query: "x".repeat(5000) } });
  hold({ type: "translate", params: { text: "x".repeat(20000) } });
  allow({ type: "search", params: { query: "hello" } });
  hold({ type: "summarize", text: "hi", body: { a: 1 } });
  hold({ type: "translate", text: "hi", body: "x" });
});

test("r7-B5 mergePolicies throws on malformed fields instead of laundering", () => {
  for (const bad of [{ maxPayloadBytes: 0 }, { maxPayloadBytes: -1 },
    { maxPayloadBytes: NaN }, { maxPayloadBytes: "10" }, { allowActions: "list" },
    { approvalDataClasses: 42 }, { approvalDataClasses: [42] }, { allowedFields: [42] }])
    assert.throws(() => mergePolicies(DEFAULT_POLICY, bad), TypeError, JSON.stringify(bad));
  // Tightening string deny list stays accepted (existing contract).
  assert.ok(mergePolicies(DEFAULT_POLICY, { denyActions: "read_file" })
    .denyActions.includes("read_file"));
});

test("r7-B6 allowlist entries with path/query/fragment/port are malformed", () => {
  for (const h of ["example.com/admin", "example.com#frag", "example.com?x=1",
    "example.com:8443", "example.com#@evil", "https://example.com"]) {
    const v = evaluate({ type: "fetch", url: "https://example.com/x" },
      { ...DEFAULT_POLICY, allowedHosts: [h] });
    assert.notEqual(v.decision, "allow", h);
    assert.ok(v.codes.includes("MALFORMED_POLICY"), h + " -> " + v.codes);
    assert.throws(() => new AllowlistStore([h]), TypeError, h);
    assert.throws(() => mergePolicies(DEFAULT_POLICY, { allowedHosts: [h] }), TypeError, h);
  }
  allow({ type: "fetch", url: "https://example.com/x" });
  assert.deepEqual(new AllowlistStore(["2606:4700:4700::1111"]).current().hosts,
    ["2606:4700:4700::1111"]);
});

test("r7-B7 index.d.ts matches runtime signatures", () => {
  const dts = readFileSync(new URL("../index.d.ts", import.meta.url), "utf8");
  assert.match(dts, /PartialPolicy/);
  assert.match(dts, /mergePolicies\(\.\.\.policies: PartialPolicy\[\]\)/);
  assert.match(dts, /isSensitiveKey\(key: string, value\?: unknown\)/);
  assert.match(dts, /evaluateShadow\(action: unknown, livePolicy: Policy \| undefined, candidatePolicy: Policy\)/);
  assert.match(dts, /gate\(action: unknown, opts: GateOptions\)/); // log is required: types must not bless the always-deny call
  assert.match(dts, /createGate\(opts:/);
});
