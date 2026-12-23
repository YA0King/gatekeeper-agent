// Round 41: root-cause hardening (tasked as round 40 on the 513
// baseline; local tree was already 518 after the model-review round).
// (1) Exact-by-default allowlist: bare entry = exact host only,
//     "*.parent" = explicit subdomain grant.
// (2) Snapshot authenticity: store-issued brand or HMAC; unkeyed
//     digest alone is forgeable and refused.
// (3) Amount nouns/per<X> structural, parse depth cap, velocity
//     deny-downgrade, audit cross-field shard + BOM recover.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync, appendFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  evaluate, mergePolicies, AllowlistStore, spendAmountOf, parseActionJson,
  isMalformedAllowlistEntry, DEFAULT_POLICY,
} from "../index.js";
import { AuditLog } from "../src/audit.js";
import { createGate } from "../src/gatekeeper.js";

const d = (url, hosts) => evaluate({ type: "fetch", url },
  { ...DEFAULT_POLICY, allowedHosts: hosts }).decision;

test("r41-1: exact-by-default; explicit wildcard subdomain grant", () => {
  assert.equal(d("https://example.com/", ["example.com"]), "allow");
  assert.equal(d("https://api.example.com/", ["example.com"]), "require_approval");
  assert.equal(d("https://a.b.example.com/", ["example.com"]), "require_approval");
  assert.equal(d("https://api.example.com/", ["*.example.com"]), "allow");
  assert.equal(d("https://a.b.example.com/", ["*.example.com"]), "allow");
  assert.equal(d("https://example.com/", ["*.example.com"]), "require_approval");
  for (const parent of ["gitee.io", "onmicrosoft.com", "daily.co", "uk.com", "some-new-hosting.example"])
    assert.equal(d(`https://attacker.${parent}/`, [parent]), "require_approval", parent);
  assert.equal(isMalformedAllowlistEntry("*.github.io"), true);
  assert.equal(isMalformedAllowlistEntry("*.gitee.io"), true);
  assert.equal(isMalformedAllowlistEntry("*.example.com"), false);
  assert.equal(d("https://attacker.github.io/", ["*.github.io"]), "require_approval");
  assert.throws(() => new AllowlistStore(["*.github.io"]), TypeError);
  assert.throws(() => mergePolicies({ allowedHosts: ["*.github.io"] }), TypeError);
  assert.deepEqual(mergePolicies({ allowedHosts: ["*.example.com"] },
    { allowedHosts: ["api.example.com"] }).allowedHosts, ["api.example.com"]);
  assert.deepEqual(mergePolicies({ allowedHosts: ["*.example.com"] },
    { allowedHosts: ["*.api.example.com"] }).allowedHosts, ["*.api.example.com"]);
  assert.deepEqual(mergePolicies({ allowedHosts: ["example.com"] },
    { allowedHosts: ["api.example.com"] }).allowedHosts, ["api.example.com"]);
  assert.equal(mergePolicies({ allowedHosts: ["*.example.com"] },
    { allowedHosts: ["*.other.com"] }).allowedHosts, null);
  assert.equal(mergePolicies({ allowedHosts: ["evil.example.com"] }, {}).allowedHosts, null);
});

test("r41-2: snapshot authenticity — forged digest refused, issued/HMAC accepted", () => {
  const hosts = ["evil.example.com"], version = 999999;
  const forged = { version, hosts,
    digest: createHash("sha256").update(JSON.stringify({ version, hosts })).digest("hex") };
  assert.equal(evaluate({ type: "fetch", url: "https://evil.example.com/" },
    { ...DEFAULT_POLICY, allowedHosts: forged }).decision, "require_approval");
  assert.equal(mergePolicies({ allowedHosts: forged }).allowedHosts, null);
  const store = new AllowlistStore(["good.example.com"], 3);
  const snap = store.current();
  assert.equal(evaluate({ type: "fetch", url: "https://good.example.com/" },
    { ...DEFAULT_POLICY, allowedHosts: snap }).decision, "allow");
  const copy = JSON.parse(JSON.stringify(snap));
  assert.equal(evaluate({ type: "fetch", url: "https://good.example.com/" },
    { ...DEFAULT_POLICY, allowedHosts: copy }).decision, "require_approval");
  process.env.GATEKEEPER_ALLOWLIST_HMAC_KEY = "round41-test-key-0123456789";
  try {
    const keyed = new AllowlistStore(["good.example.com"], 3);
    const keyedCopy = JSON.parse(JSON.stringify(keyed.current()));
    assert.equal(evaluate({ type: "fetch", url: "https://good.example.com/" },
      { ...DEFAULT_POLICY, allowedHosts: keyedCopy }).decision, "allow");
    const tampered = { ...keyedCopy, hosts: ["evil.example.com"] };
    assert.equal(evaluate({ type: "fetch", url: "https://evil.example.com/" },
      { ...DEFAULT_POLICY, allowedHosts: tampered }).decision, "require_approval");
    assert.deepEqual(mergePolicies({ allowedHosts: keyedCopy }).allowedHosts.hosts,
      ["good.example.com"]);
  } finally { delete process.env.GATEKEEPER_ALLOWLIST_HMAC_KEY; }
  const s2 = new AllowlistStore(["good.example.com"], 1).current();
  const p = { ...DEFAULT_POLICY, allowedHosts: s2 };
  assert.equal(evaluate({ type: "fetch", url: "https://good.example.com/" }, p).decision, "allow");
  const p2 = { ...DEFAULT_POLICY, allowedHosts: { ...s2, extra: "x" } };
  assert.equal(evaluate({ type: "fetch", url: "https://good.example.com/" }, p2).decision,
    "require_approval");
});

test("r41-3: amount nouns and structural per<X> unit price", () => {
  const spend = (params) => spendAmountOf({ type: "read_file", path: "n.md", params });
  for (const k of ["arrears", "debts", "obligations", "takeHome", "withholding",
    "deduction", "severance", "perDiem", "travelAllowance", "housingAllowance",
    "cashAdvance", "drawdown", "overdraft", "capture", "captures", "refunds",
    "redemption", "receivables", "payables"])
    assert.equal(spend({ [k]: 900 }), 900, k);
  assert.equal(spend({ perPair: 9, pairs: 100 }), 900);
  assert.equal(spend({ perBatch: 9, batches: 100 }), 900);
  assert.equal(spend({ perContainer: 9, containers: 100 }), 900);
  assert.equal(spend({ perLoad: 9, loads: 100 }), 900);
  assert.equal(spendAmountOf({ type: "search", query: "x", params: { perPage: 100 } }), 0);
});

test("r41-4: parseActionJson depth/key caps (parser DoS)", () => {
  assert.throws(() => parseActionJson("[".repeat(100000)), /too deep/);
  assert.throws(() => parseActionJson('{"a":'.repeat(1000) + "1" + "}".repeat(1000)), /too deep/);
  assert.deepEqual(parseActionJson('{"a":[1,{"b":2}]}'), { a: [1, { b: 2 }] });
});

test("r41-5: velocity cap does not downgrade deny", async () => {
  const dir = mkdtempSync(join(tmpdir(), "gk-r41-"));
  const log = new AuditLog(join(dir, "audit.jsonl"));
  const gate = createGate({ log, maxActionsPerMinute: 1,
    policy: { ...DEFAULT_POLICY, allowedHosts: ["example.com"] } });
  const v1 = await gate.gate({ type: "fetch", url: "https://example.com/" });
  assert.equal(v1.decision, "allow");
  const v2 = await gate.gate({ type: "export_private_key" });
  assert.equal(v2.decision, "deny");
  assert.ok(v2.codes.includes("DENY_LIST"));
});

test("r41-6: audit cross-field secret shard blanked; BOM recover", () => {
  const dir = mkdtempSync(join(tmpdir(), "gk-r41-"));
  const path = join(dir, "audit.jsonl");
  const log = new AuditLog(path);
  const secret = "sk-proj-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6";
  log.append({ action: { type: "search_web", a: secret.slice(8, 28), b: secret.slice(20, 40) },
    decision: "require_approval", reasons: [secret.slice(32)], approver: secret.slice(14, 34) });
  const raw = readFileSync(path, "utf8");
  assert.ok(!raw.includes(secret.slice(8, 28)), "shard a leaked");
  assert.ok(!raw.includes(secret.slice(20, 40)), "shard b leaked");
  assert.ok(!raw.includes(secret.slice(32)), "shard tail leaked");
  const path2 = join(dir, "audit2.jsonl");
  const log2 = new AuditLog(path2);
  log2.append({ action: { type: "search_web", query: "x" }, decision: "allow", reasons: ["ok"] });
  const body = readFileSync(path2, "utf8");
  writeFileSync(path2, "\uFEFF" + body);
  appendFileSync(path2, '{"seq":1,"partial"');
  const log3 = new AuditLog(path2);
  assert.ok(log3.corrupt?.incompleteTail);
  const r = log3.recoverIncompleteTail();
  assert.equal(r.ok, true, JSON.stringify(r));
});
