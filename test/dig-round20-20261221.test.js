import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, mergePolicies, scanPayload, redact, DEFAULT_POLICY } from "../src/policy.js";
const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com", "api.example.com"], maxAutoAmountUsd: 100 };
const d = (a, p = P) => evaluate(a, p).decision;
const S = "sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3N4O5p6";

test("r20: collection exemption is terminal-only; verbs and merge fields tighten", () => {
  assert.equal(d({ type: "fetch", url: "https://api.example.com/v1/orders/123/cancel" }), "require_approval");
  assert.equal(d({ type: "fetch", url: "https://api.example.com/v1/issues?limit=10" }), "allow");
  assert.equal(d({ type: "fetch", url: "https://api.example.com/v1/users/123/freeze" }), "require_approval");
  assert.equal(d({ type: "search", query: "x", fieldA: "1", fieldB: "2" },
    mergePolicies({ allowedFields: ["fieldA"] }, { allowedFields: ["fieldB"] })), "require_approval");
  assert.equal(d({ type: "search", query: "x", params: { pricePerGB: 60, gb: 2 } }), "require_approval");
  assert.equal(d({ type: "fetch", url: "https://example.com/v1/x?amount=60&to=alice_smith" }), "require_approval");
  assert.equal(d({ type: "fetch", url: "https://api.example.com/v1/stocks/AAPL/quote", headers: { Accept: "application/json" } }), "allow");
  assert.equal(d({ type: "list", params: { pageToken: "CAoQAA", pageSize: 20 } }), "allow");
});

test("r20: interleaved pieces, braille/PUA bytes, hex fragment redact", () => {
  const chunks = []; for (let i = 0; i < S.length; i += 7) chunks.push(Buffer.from(S.slice(i, i + 7)).toString("base64url"));
  const inter = {}; chunks.forEach((c, i) => { inter["p" + i] = c; inter["n" + i] = "note" + i + "abcd"; });
  assert.equal(scanPayload({ params: inter }), true);
  assert.equal(scanPayload({ q: [...Buffer.from(S)].map((b) => String.fromCodePoint(0x2800 + b)).join("") }), true);
  assert.equal(scanPayload({ q: [...Buffer.from(S)].map((b) => String.fromCodePoint(0xe000 + b)).join("") }), true);
  const hex = Buffer.from(S).toString("hex");
  assert.equal(JSON.stringify(redact({ a: hex.slice(0, 64), b: hex.slice(64) })).includes(hex.slice(0, 16)), false);
  assert.equal(scanPayload({ text: "hello world this is a normal sentence" }), false);
});
