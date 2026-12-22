import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, scanPayload, DEFAULT_POLICY } from "../src/policy.js";
const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com", "api.example.com"], maxAutoAmountUsd: 100 };
const d = (a) => evaluate(a, P);

test("r21: query recipient codes, verb compounds, collection subresources", () => {
  assert.deepEqual(d({ type: "fetch", url: "https://example.com/v1/x?amount=60&to=alice_smith" }).codes, ["RECIPIENT_FIELD"]);
  assert.equal(d({ type: "fetch", url: "https://api.example.com/api/item-delete" }).decision, "require_approval");
  assert.equal(d({ type: "fetch", url: "https://api.example.com/v1/orders/123/items" }).decision, "allow");
  assert.equal(d({ type: "fetch", url: "https://example.com/x?action=cancelOrder" }).decision, "require_approval");
  assert.equal(d({ type: "search", query: "x", params: { type: "freeze_card" } }).decision, "require_approval");
  assert.equal(d({ type: "fetch", url: "https://example.com/x", headers: { Origin: "https://news.site" } }).decision, "require_approval"); // round37: foreign Origin header holds
});

test("r21: layered encoding and query fragments", () => {
  const S = "sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3N4O5p6";
  const braille = [...Buffer.from(S)].map((b) => String.fromCodePoint(0x2800 + b)).join("");
  assert.equal(scanPayload({ q: Buffer.from(braille).toString("base64") }), true);
  const b64 = Buffer.from(S).toString("base64url");
  const parts = []; for (let i = 0; i < b64.length; i += 8) parts.push(b64.slice(i, i + 8));
  const url = "https://example.com/x?" + parts.map((p, i) => "p" + i + "=" + p).join("&");
  assert.equal(d({ type: "fetch", url }).decision, "require_approval");
});
