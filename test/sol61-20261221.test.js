// Sol 6.1 review (reviews/review-jarvis-sol61-20261221.md): 5 findings.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { evaluate, normalizeType, evaluateRedirectHop, ApprovalStore, DEFAULT_POLICY } from "../index.js";

test("sol61-1: overlong type is unknown, never truncated into an allowed name", () => {
  const evil = "read_file" + " ".repeat(503) + "shell_exec";
  assert.equal(normalizeType(evil), "");
  assert.notEqual(evaluate({ type: evil, path: "x" }).decision, "allow");
  assert.equal(normalizeType("A".repeat(5000)), "");
  assert.equal(evaluate({ type: "read_file", path: "README.md" }).decision, "allow");
});

test("sol61-2: consume/reserve return frozen bound copy; mutating original cannot change it", () => {
  const s = new ApprovalStore();
  const a = { type: "purchase", amountUsd: 1, nested: { to: "a@example.com" } };
  const id = s.request(a); s.approve(id, "human");
  const r = s.consume(id, a);
  assert.equal(r.ok, true);
  a.amountUsd = 1000; a.nested.to = "evil@example.com";
  assert.equal(r.action.amountUsd, 1);
  assert.equal(r.action.nested.to, "a@example.com");
  assert.ok(Object.isFrozen(r.action) && Object.isFrozen(r.action.nested));
  assert.throws(() => { r.action.amountUsd = 5; }, TypeError);

  const s2 = new ApprovalStore();
  const b = { type: "purchase", amountUsd: 2 };
  const id2 = s2.request(b); s2.approve(id2, "human");
  const rv = s2.reserve(id2, b);
  assert.equal(rv.ok, true); assert.equal(rv.action.amountUsd, 2);
  b.amountUsd = 999;
  const c = s2.commit(rv.reservationId);
  assert.equal(c.ok, true); assert.equal(c.action.amountUsd, 2);
});

test("sol61-3: redirect hop without DNS results holds; public answers allow", () => {
  const pol = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
  const base = { from: "https://example.com/a", location: "/next", policy: pol };
  assert.equal(evaluateRedirectHop(base).decision, "require_approval");
  assert.equal(evaluateRedirectHop({ ...base, resolvedAddresses: [] }).decision, "require_approval");
  assert.equal(evaluateRedirectHop({ ...base, resolvedAddresses: ["10.0.0.1"] }).decision, "require_approval");
  assert.equal(evaluateRedirectHop({ ...base, resolvedAddresses: ["93.184.216.34"] }).decision, "allow");
});

test("sol61-4: explicit zero approval config honored, not widened to defaults", () => {
  const z = new ApprovalStore({ maxPending: 0, reserveTtlMs: 0 });
  assert.equal(z.maxPending, 0);
  assert.equal(z.reserveTtlMs, 0);
  assert.equal(z.request({ type: "purchase", amountUsd: 1 }).ok, false); // round36: quota refusal is {ok:false}
  const d = new ApprovalStore();
  assert.equal(d.maxPending, 10_000);
  assert.equal(d.reserveTtlMs, 60_000);
});

test("sol61-5: oversized stdin rejected whole: exit 2, nothing gated or audited", () => {
  const dir = mkdtempSync(join(tmpdir(), "gk-sol61-"));
  const big = JSON.stringify({ type: "read_file", path: "README.md", note: "x".repeat(4_999_900) }) + "\n"
    + (JSON.stringify({ type: "read_file", path: "README.md" }) + "\n").repeat(10);
  let code = 0, out = "";
  try {
    out = execFileSync(process.execPath, [new URL("../src/gatekeeper.js", import.meta.url).pathname, "--stdin", "--json"],
      { input: big, cwd: dir, encoding: "utf8", timeout: 60_000 });
  } catch (e) { code = e.status; out = String(e.stdout || ""); }
  assert.equal(code, 2);
  assert.equal(out.trim(), "");
  const audit = join(dir, "audit.jsonl");
  assert.ok(!existsSync(audit) || readFileSync(audit, "utf8").trim() === "");
});
