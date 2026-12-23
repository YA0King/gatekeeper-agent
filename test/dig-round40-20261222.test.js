// Round 40: Jarvis GPT-6 + Sol 6.1 independent source review
// (reviews/review-jarvis-gpt6-round40-20261222.md,
//  reviews/review-jarvis-sol61-round40-20261222.md).
// True findings fixed; false positives noted in dig-loop.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { evaluate, ApprovalStore, AuditLog, createGate, snapshotAction, SNAPSHOT_ERROR } from "../index.js";

const base = { denyActions: [], approvalActions: [], approvalDataClasses: [], maxPayloadBytes: 65_536, allowedFields: [] };

test("r40-1: type/tool both allowlisted but different still holds (GPT-6)", () => {
  const v = evaluate(
    { type: "read_file", tool: "fetch", url: "https://example.com/" + "a".repeat(9000) },
    { ...base, allowActions: ["read_file", "fetch"], allowedHosts: ["example.com"], maxAutoAmountUsd: 0 });
  assert.equal(v.decision, "require_approval");
  assert.ok(v.codes.includes("TOOL_MISMATCH"));
  // identical identity still allowed
  const ok = evaluate({ type: "read_file", tool: "read_file", path: "notes.md" },
    { ...base, allowActions: ["read_file"], allowedHosts: null, maxAutoAmountUsd: 0 });
  assert.equal(ok.decision, "allow");
});

test("r40-2: Date snapshots to immutable ISO string, cannot mutate after approval (Sol)", () => {
  assert.equal(snapshotAction({ at: new Date(0) }).at, "1970-01-01T00:00:00.000Z");
  assert.equal(snapshotAction({ at: new Date(NaN) }).at, SNAPSHOT_ERROR);
  const store = new ApprovalStore();
  const action = { type: "read_file", path: "notes.txt", effectiveAt: new Date("2025-01-01T00:00:00.000Z") };
  const id = store.request(action, "did:agent:alice");
  assert.equal(typeof id, "string");
  store.approve(id, "did:human:reviewer");
  const r = store.reserve(id, action, "did:agent:alice");
  assert.equal(r.ok, true);
  assert.equal(r.action.effectiveAt, "2025-01-01T00:00:00.000Z"); // string: no setTime mutation path
  action.effectiveAt.setTime(Date.parse("2035-01-01T00:00:00.000Z"));
  assert.equal(r.action.effectiveAt, "2025-01-01T00:00:00.000Z");
  assert.equal(store.commit(r.reservationId).ok, true);
});

test("r40-3: verify() sees same-size on-disk tamper via existing handle (GPT-6+Sol)", () => {
  const dir = mkdtempSync(join(tmpdir(), "gk-r40-"));
  const p = join(dir, "audit.jsonl");
  const log = new AuditLog(p);
  log.append({ action: { type: "read_file", path: "notes.txt" }, decision: "allow", reasons: [] });
  assert.equal(log.verify().ok, true);
  writeFileSync(p, readFileSync(p, "utf8").replace('"decision":"allow"', '"decision":"deny "'));
  assert.equal(log.verify().ok, false);
});

test("r40-4: blank lines in audit file are corruption (Sol)", () => {
  const dir = mkdtempSync(join(tmpdir(), "gk-r40-"));
  const p = join(dir, "audit.jsonl");
  const log = new AuditLog(p);
  log.append({ action: { type: "read_file", path: "notes.txt" }, decision: "allow", reasons: [] });
  log.append({ action: { type: "read_file", path: "b.txt" }, decision: "allow", reasons: [] });
  writeFileSync(p, readFileSync(p, "utf8").replace("\n", "\n   \n")); // blank BETWEEN entries
  const fresh = new AuditLog(p);
  assert.equal(fresh.verify().ok, false);
  assert.equal(log.verify().ok, false);
});

test("r40-5: recordSpend binds frozen snapshot, getter read once (Sol)", () => {
  let reads = 0;
  const action = { type: "purchase", get amountUsd() { reads++; return reads === 1 ? 1 : 1000; } };
  const gate = createGate({ log: { append() {} }, maxActionsPerMinute: 100, maxSpendUsdPerHour: 10 });
  const rec = gate.recordSpend(action);
  assert.equal(rec.spendLastHourUsd, 1);
  assert.equal(rec.action.amountUsd, 1); // frozen snapshot is what executor must run
  assert.ok(Object.isFrozen(rec.action));
  assert.equal(typeof rec.snapshotDigest, "string");
});
