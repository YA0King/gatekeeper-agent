import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, scanPayload, DEFAULT_POLICY } from "../src/policy.js";
const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com", "api.example.com"], maxAutoAmountUsd: 100 };
const d = (u) => evaluate({ type: "fetch", url: u }, P).decision;

test("r23: task dispatch, deep verb-id, docPath api guard, concat verbs, noun FP", () => {
  assert.equal(d("https://example.com/x?task=delete&id=1"), "require_approval");
  assert.equal(d("https://api.example.com/v1/orders/123/items/delete"), "require_approval");
  assert.equal(d("https://api.example.com/api/search/delete/123"), "require_approval");
  assert.equal(d("https://api.example.com/api/deleteitem?id=1"), "require_approval");
  assert.equal(d("https://api.example.com/api/transferHistory"), "allow");
  assert.equal(d("https://api.example.com/v1/history"), "allow");
  const S = "sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3N4O5p6";
  const caesar = S.replace(/[a-zA-Z]/g, (c) => String.fromCharCode((c <= "Z" ? 65 : 97) + (c.charCodeAt(0) - (c <= "Z" ? 65 : 97) + 3) % 26));
  assert.equal(scanPayload({ q: Buffer.from(caesar).toString("base64") }), true);
});
