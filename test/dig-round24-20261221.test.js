import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, scanPayload, DEFAULT_POLICY } from "../src/policy.js";
const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com", "api.example.com"], maxAutoAmountUsd: 100 };
const d = (u) => evaluate({ type: "fetch", url: u }, P).decision;

test("r24: exact verb segment overrides doc exemption; noun/metadata FP", () => {
  assert.equal(d("https://api.example.com/api/delete/123-history"), "require_approval");
  assert.equal(d("https://example.com/items/123/delete"), "require_approval");
  assert.equal(d("https://api.example.com/api/paymentMethods"), "allow");
  assert.equal(d("https://api.example.com/api/clearCache"), "require_approval");
  assert.equal(evaluate({ type: "search", query: "x", params: { tokenCount: 1000 } }, P).decision, "allow");
  const S = "sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3N4O5p6";
  const ent = [...S].map((c) => "&#X" + c.charCodeAt(0).toString(16) + ";").join("");
  assert.equal(scanPayload({ q: Buffer.from(ent).toString("base64") }), true);
});
