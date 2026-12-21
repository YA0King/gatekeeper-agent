import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, scanPayload, DEFAULT_POLICY } from "../src/policy.js";
const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com", "api.example.com"], maxAutoAmountUsd: 100 };
const d = (u) => evaluate({ type: "fetch", url: u }, P).decision;

test("r22: camel verbs, verb-as-id, deep subresources, slug/search FP", () => {
  assert.equal(d("https://api.example.com/api/deleteItem"), "require_approval");
  assert.equal(d("https://api.example.com/v1/orders/delete"), "require_approval");
  assert.equal(d("https://api.example.com/v1/orders/123/items/456"), "allow");
  assert.equal(d("https://example.com/search?query=how+to+delete+account"), "allow");
  assert.equal(d("https://example.com/news/delete-account-guide"), "allow");
  assert.equal(d("https://example.com/x?action=wipe"), "require_approval");
  assert.equal(d("https://example.com/x?amount_usd=60&recipient_id=alice"), "require_approval");
  assert.equal(scanPayload({ q: "task=view" }), false);
});
