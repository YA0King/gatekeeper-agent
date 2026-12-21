import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, mergePolicies, redact, scanPayload, DEFAULT_POLICY } from "../src/policy.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"], maxAutoAmountUsd: 100 };
const d = (a, p = P) => evaluate(a, p).decision;
const S = "sk-A1b2C3d4E5f6G7h8I9j0K1l2M3";

test("r18: merge fragment defaults, nested structured prose, header shapes", () => {
  assert.equal(d({ type: "search", query: "x", dataClasses: ["identity"] }, mergePolicies({})), "require_approval");
  assert.equal(d({ type: "delete_account" }, mergePolicies({})), "deny");
  assert.equal(d({ type: "search", query: '{"order":{"amount":10000}}' }), "require_approval");
  assert.equal(d({ type: "search", query: '[{"type":"purchase"}]' }), "require_approval");
  assert.equal(d({ type: "fetch", url: "https://example.com/api", headers: [["X-Recipient", "alice_smith"]] }), "require_approval");
  assert.equal(d({ type: "fetch", url: "https://example.com/api", headers: { "X-Payee": "alice" } }), "require_approval");
});

test("r18: wash words, amount/multiplier keys, recipient context, query hosts, url verbs", () => {
  assert.equal(d({ type: "hack_search", query: "x" }), "require_approval");
  assert.equal(d({ type: "payment", donation: 10000 }), "require_approval");
  assert.equal(d({ type: "fetch", url: "https://example.com/x", params: { price: 60, days: 200 } }), "require_approval");
  assert.equal(d({ type: "search", query: "x", params: { amount: 60, customer: "alice_smith" } }), "require_approval");
  assert.equal(d({ type: "fetch", url: "https://example.com/go?imageUrl=https%3A%2F%2Fevil.com%2Fx" }), "require_approval");
  assert.equal(d({ type: "fetch", url: "https://example.com/go?next=https%253A%252F%252Fevil.com" }), "require_approval");
  assert.equal(d({ type: "fetch", url: "https://example.com/api/payout" }), "require_approval");
  assert.equal(d({ type: "fetch", url: "https://example.com/v1/accounts:transfer" }), "require_approval");
});

test("r18: per-piece encodings, key/hex fragment redact, invisible encoding", () => {
  const pieces = []; for (let i = 0; i < S.length; i += 7) pieces.push(S.slice(i, i + 7));
  const p1 = {}; pieces.forEach((p, i) => { p1["p" + i] = Buffer.from(p).toString("base64url"); });
  assert.equal(scanPayload({ params: p1 }), true);
  const rev = {}; pieces.forEach((p, i) => { rev["p" + i] = [...p].reverse().join(""); });
  assert.equal(scanPayload({ params: rev }), true);
  const keyfrag = { "2_123456789ABCD": "x", "1_sk-A1b2C3d4E5f": "x" };
  assert.equal(JSON.stringify(redact({ params: keyfrag })).includes("sk-A1b2"), false);
  const hex = Buffer.from(S).toString("hex");
  const hp = { a: hex.slice(0, 64).padEnd(64, "0"), b: hex.slice(64).padEnd(64, "0") };
  assert.equal(JSON.stringify(redact({ params: hp })).includes(hp.a.slice(0, 16)), false);
  const zw = [...Buffer.from(S)].flatMap((b) => [...b.toString(2).padStart(8, "0")].map((bit) => (bit === "1" ? "\u200c" : "\u200b"))).join("");
  assert.equal(scanPayload({ q: zw }), true);
});
