import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, mergePolicies, scanPayload, DEFAULT_POLICY } from "../src/policy.js";
const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com", "api.example.com"], maxAutoAmountUsd: 100 };
const d = (a, p = P) => evaluate(a, p).decision;
const S = "sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3N4O5p6";

test("r19: Accept header and REST collections are not false positives", () => {
  assert.equal(d({ type: "fetch", url: "https://api.example.com/v1/items/12345", headers: { Accept: "application/json" } }), "allow");
  assert.equal(d({ type: "fetch", url: "https://api.example.com/v1/orders?status=shipped&limit=10" }), "allow");
  assert.equal(d({ type: "fetch", url: "https://api.example.com/v1/transfers?limit=10" }), "allow");
  assert.equal(scanPayload({ text: "❤️".repeat(40) }), false);
});

test("r19: merge cannot replace away default deny/approval/dataClasses", () => {
  assert.equal(d({ type: "search", query: "x", dataClasses: ["identity"] }, mergePolicies({ approvalDataClasses: ["public"] })), "require_approval");
  assert.equal(d({ type: "delete_account" }, mergePolicies({ denyActions: ["x"] })), "deny");
  assert.equal(d({ type: "fetch", url: "https://example.com/go?next=%2f%2fevil.com" }), "require_approval");
  assert.equal(d({ type: "fetch", url: "https://example.com/api/disburse" }), "require_approval");
  assert.equal(d({ type: "search", query: "x", params: { pricePerSeat: 60, seats: 2 } }), "require_approval");
  assert.equal(d({ type: "search", query: "x", amount: 60, params: { to: "alice_smith" } }), "require_approval");
});

test("r19: crowded per-piece and nested byte encodings still caught; reasons do not echo", () => {
  const chunks = []; for (let i = 0; i < S.length; i += 7) chunks.push(S.slice(i, i + 7));
  const crowded = Object.fromEntries([...chunks.map((c, i) => ["p" + i, Buffer.from(c).toString("base64url")]),
    ...Array.from({ length: 60 }, (_, i) => ["note" + i, "hello world item " + i])]);
  assert.equal(scanPayload({ params: crowded }), true);
  assert.equal(scanPayload({ values: [...S].map((c) => [c.charCodeAt(0)]) }), true);
  assert.equal(JSON.stringify(evaluate({ type: S }, P).reasons).includes("A1b2"), false);
});
