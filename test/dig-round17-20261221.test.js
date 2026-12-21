import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, mergePolicies, redact, scanPayload, parseActionJson, DEFAULT_POLICY } from "../src/policy.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com", "en.wikipedia.org"], maxAutoAmountUsd: 100 };
const d = (a, p = P) => evaluate(a, p).decision;
const S = "sk-A1b2C3d4E5f6G7h8I9j0K1l2M3";

test("r17: framework tool names and nested noun forms", () => {
  assert.equal(d({ type: "FileReadTool", path: "notes.md" }), "allow");
  assert.equal(d({ type: "search_tool", query: "x" }), "allow");
  assert.equal(d({ type: "getWeather" }), "allow");
  assert.equal(d({ type: "WebsiteSearchTool", query: "x" }), "allow");
  assert.equal(d({ type: "list", params: { type: "money_movement" } }), "require_approval");
  assert.equal(d({ type: "list", params: { type: "data_exfiltration_tool" } }), "require_approval");
  assert.equal(d({ type: "refund_payment_search_web", query: "x" }), "require_approval");
  assert.equal(d({ type: "list", params: { type: "email_customer" } }), "require_approval");
});

test("r17: structured strings in prose/wrapper keys, headers, split email", () => {
  assert.equal(d({ type: "search", query: "x", params: { content: '{"amount":10000,"to":"alice_smith"}' } }), "require_approval");
  assert.equal(d({ type: "search", query: '{"amount":10000}' }), "require_approval");
  assert.equal(d({ type: "search", query: "cats" }), "allow");
  assert.equal(d({ type: "fetch", url: "https://example.com/api", headers: { "X-Recipient": "alice_smith" } }), "require_approval");
  assert.equal(d({ type: "fetch", url: "https://example.com/api", headers: { "X-Forwarded-For": "8.8.8.8, 169.254.169.254" } }), "require_approval");
  assert.equal(d({ type: "search", query: "x", params: { user: "victim", domain: "example.com" } }), "require_approval");
  assert.equal(d({ type: "search", query: "x", params: { phone: 14155550132 } }), "require_approval");
});

test("r17: merge fragment semantics and benign false positives", () => {
  const m = mergePolicies(DEFAULT_POLICY, { denyActions: ["purchase"] });
  assert.equal(evaluate({ type: "search", query: "x" }, m).decision, "allow");
  assert.equal(Object.isFrozen(m.denyActions), true);
  assert.equal(d({ type: "fetch", url: "https://example.com/help/reset-password" }), "allow");
  assert.equal(d({ type: "fetch", url: "https://en.wikipedia.org/wiki/Password" }), "allow");
  assert.equal(d({ type: "read_file", path: "src/auth/password.ts" }), "allow");
  assert.equal(d({ type: "fetch", url: "https://example.com/subscription/plans" }), "allow");
  assert.equal(d({ type: "fetch", url: "https://example.com/order-status" }), "allow");
  assert.equal(d({ type: "search", query: "x", params: { source: "web" } }), "allow");
});

test("r17: fragment order, per-piece base64, redact wide array, non-finite JSON", () => {
  const parts = []; for (let i = 0; i < S.length; i += 8) parts.push(S.slice(i, i + 8));
  const params = {}; [...parts].reverse().forEach((p, i) => { params["part" + (parts.length - i)] = p; });
  assert.equal(scanPayload({ params }), true);
  assert.equal(JSON.stringify(redact({ params })).includes(parts[0]), false);
  const b64 = {}; parts.forEach((p, i) => { b64["p" + i] = Buffer.from(p).toString("base64"); });
  assert.equal(scanPayload({ params: b64 }), true);
  assert.equal(redact(new Array(100000)), "[REDACTED:oversized]");
  assert.throws(() => parseActionJson('{"type":"list","params":{"max_results":1e999}}'), /non-finite/);
});
