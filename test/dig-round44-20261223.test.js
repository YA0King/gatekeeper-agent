import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync, appendFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog, canonical } from "../src/audit.js";
import { createHash } from "node:crypto";

const entry = (i) => ({ agentDid: "did:x", action: { type: "fetch", i }, decision: "allow", reasons: [] });

test("r44 suffix adopt refuses same-size prefix tamper + external append (r38B4 root cause)", () => {
  const dir = mkdtempSync(join(tmpdir(), "r44-")); const path = join(dir, "a.jsonl");
  const a = new AuditLog(path), b = new AuditLog(path);
  for (let i = 0; i < 10; i++) a.append(entry(i));
  b.append(entry(99)); // external append: suffix adopt path
  const lines = readFileSync(path, "utf8").split("\n");
  lines[3] = lines[3].replace('"allow"', '"deny!"'); // same-size prefix tamper
  writeFileSync(path, lines.join("\n"));
  assert.throws(() => a.append(entry(100)), /changed|tamper|extend/);
});

test("r44 alternating writers still adopt clean suffixes", () => {
  const dir = mkdtempSync(join(tmpdir(), "r44-")); const path = join(dir, "a.jsonl");
  const a = new AuditLog(path), b = new AuditLog(path);
  for (let i = 0; i < 20; i++) { a.append(entry(i)); b.append(entry(100 + i)); }
  assert.equal(a.verify().ok, true); assert.equal(b.verify().ok, true);
  assert.equal(a.entries.length, 40); assert.equal(b.entries.length, 40);
});

test("r44 suffix with blank line or extra field (hash recomputed) refused", () => {
  for (const mode of ["blank", "extra"]) {
    const dir = mkdtempSync(join(tmpdir(), "r44-")); const path = join(dir, "a.jsonl");
    const a = new AuditLog(path);
    a.append(entry(1));
    const forged = { ...a.entries[0], seq: 1, prev: a.lastHash };
    if (mode === "extra") forged.evil = true;
    const { hash: _h, mac: _m, ...rest } = forged;
    forged.hash = createHash("sha256").update(canonical(rest)).digest("hex");
    appendFileSync(path, (mode === "blank" ? "\n" : "") + JSON.stringify(forged) + "\n");
    assert.throws(() => a.append(entry(2)), /changed|tamper|extend|corrupt|fork/, mode);
  }
});

import { fileAnchorSink, readAnchors } from "../src/audit.js";
import { appendFileSync as _app, truncateSync } from "node:fs";
test("r44 anchor monotonic: rollback/replay/fork/blank-middle refused", () => {
  const dir = mkdtempSync(join(tmpdir(), "r44-")); const path = join(dir, "anchors.jsonl");
  const sink = fileAnchorSink(path);
  const cp = (entries, head) => ({ entries, head, keyed: false, exportedAt: new Date().toISOString() });
  sink.put(cp(3, "a".repeat(64))); sink.put(cp(5, "b".repeat(64)));
  assert.throws(() => sink.put(cp(3, "a".repeat(64))), /rollback/);
  assert.throws(() => sink.put(cp(5, "c".repeat(64))), /fork/);
  assert.equal(readAnchors(path).length, 2);
  _app(path, JSON.stringify(cp(3, "a".repeat(64))) + "\n"); // replay old true anchor
  assert.throws(() => readAnchors(path), /non-monotonic/);
});
test("r44 suffix adopt caps huge external extension (no unbounded alloc)", () => {
  const dir = mkdtempSync(join(tmpdir(), "r44-")); const path = join(dir, "a.jsonl");
  const a = new AuditLog(path); a.append(entry(1));
  truncateSync(path, 300 * 1024 * 1024); // sparse extension past load cap
  const t0 = Date.now();
  assert.throws(() => a.append(entry(2)), /changed|tamper|extend|cap|corrupt|fork/);
  assert.ok(Date.now() - t0 < 10000, "took " + (Date.now() - t0) + "ms");
});

import { evaluate, mergePolicies, AllowlistStore, DEFAULT_POLICY, spendAmountOf, redact } from "../index.js";
test("r44 allowlist cache/subset cannot bypass revocation floor", () => {
  process.env.GATEKEEPER_ALLOWLIST_HMAC_KEY = "r44-test-key-0123456789abcdef";
  try {
    const ser = (x) => JSON.parse(JSON.stringify(x));
    const evil = { type: "fetch", url: "https://evil.example.com/" };
    const store = new AllowlistStore(["evil.example.com"], 1);
    const policy = { ...DEFAULT_POLICY, allowedHosts: ser(store.current()) };
    const subset = mergePolicies({ allowedHosts: ser(store.current()) }, { allowedHosts: ["evil.example.com", "x.example.com"] });
    assert.equal(evaluate(evil, policy).decision, "allow");
    store.publish([], { expectedVersion: 1 });
    assert.notEqual(evaluate(evil, policy).decision, "allow");
    assert.notEqual(evaluate(evil, subset).decision, "allow");
  } finally { delete process.env.GATEKEEPER_ALLOWLIST_HMAC_KEY; }
});
test("r44 amount in key / denomination scale counted", () => {
  const bp = { ...DEFAULT_POLICY, allowActions: ["purchase"], approvalActions: [], maxAutoAmountUsd: 10 };
  for (const a of [{ type: "purchase", amount1000000: 1 }, { type: "purchase", price_1000000_usd: "pro" },
    { type: "purchase", amountInMillions: 1 }, { type: "purchase", amountInThousands: 9 }]) {
    assert.ok(spendAmountOf(a) >= 9000, JSON.stringify(a) + " " + spendAmountOf(a));
    assert.notEqual(evaluate(a, bp).decision, "allow");
  }
});
test("r44 prose PII holds and redacts", () => {
  const sp = { ...DEFAULT_POLICY, allowActions: ["summarize"] };
  for (const t of ["Alice Smith lives at 742 Evergreen Terrace, born 1990-01-01.",
    "Her passport number is C79403752.", "Patient John Doe diagnosed with HIV, MRN 88412093."]) {
    assert.notEqual(evaluate({ type: "summarize", text: t }, sp).decision, "allow", t);
    assert.ok(!/742 Evergreen|1990-01-01|C79403752|88412093/.test(redact(t)), redact(t));
  }
});
