import { test } from "node:test";
import assert from "node:assert/strict";
import zlib from "node:zlib";
import { evaluate, mergePolicies, redact, scanPayload, DEFAULT_POLICY } from "../src/policy.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"], maxAutoAmountUsd: 100 };
const d = (a, p = P) => evaluate(a, p).decision;
const S = "sk-A1b2C3d4E5f6G7h8I9j0K1l2M3";

test("r16: namespace strip cannot wash deny prefix into allow suffix", () => {
  assert.equal(d({ type: "delete_account_list", path: "docs" }), "require_approval");
  assert.equal(d({ type: "export_seed_phrase_search", query: "x" }), "require_approval");
  assert.equal(d({ type: "shell_exec_calculate", query: "x" }), "require_approval");
  assert.equal(d({ type: "mcp__github__get_issue" }), "allow");
  assert.equal(d({ type: "filesystem.read_file", path: "notes.md" }), "allow");
});

test("r16: nested compound verbs, redirect query aliases, multipliers", () => {
  assert.equal(d({ type: "search", query: "x", params: { operation: "buy_now" } }), "require_approval");
  assert.equal(d({ type: "search", query: "x", params: { operation: "打钱" } }), "require_approval");
  assert.equal(d({ type: "fetch", url: "https://example.com/x?dest=https%3A%2F%2Fevil.example.org" }), "require_approval");
  assert.equal(d({ type: "fetch", url: "https://example.com/x?to=evil.example.org" }), "require_approval");
  assert.equal(d({ type: "fetch", url: "https://example.com/x", params: { price: 50, users: 200 } }), "require_approval");
  assert.equal(d({ type: "fetch", url: "https://example.com/x", params: { price: 50, quantity: 2, seats: 200 } }), "require_approval");
  assert.equal(d({ type: "fetch", url: "https://example.com/x?amount=50&quantity=200" }), "require_approval");
});

test("r16: foreign password labels and keys", () => {
  const a = { type: "summarize", text: "contraseña: hunter2x9!fake" };
  assert.equal(scanPayload(a), true);
  assert.equal(redact(a).text.includes("hunter2"), false);
  assert.equal(scanPayload({ text: "パスワード: hunter2x9!fake" }), true);
  assert.equal(d({ type: "search", query: "x", params: { "收款方": "alice_smith" } }), "require_approval");
  assert.equal(d({ type: "search", query: "x", params: { "сумма": 5000 } }), "require_approval");
  assert.equal(d({ type: "search", query: "x", params: { comando: "rm -rf /tmp/x" } }), "require_approval");
});

test("r16: merge benign dataClass, sensitive umbrella, framework wrappers", () => {
  const m = mergePolicies({ ...DEFAULT_POLICY, approvalDataClasses: ["public"] });
  assert.equal(evaluate({ type: "list", path: "docs" }, m).decision, "allow");
  assert.equal(d({ type: "list", path: "docs", dataClasses: ["identity"] }, { ...P, approvalDataClasses: ["sensitive"] }), "require_approval");
  assert.equal(d({ functionCall: { name: "search", args: { query: "cats" } } }), "allow");
  assert.equal(d({ toolName: "search", args: { query: "cats" } }), "allow");
  assert.equal(d({ action: "search", action_input: "cats" }), "allow");
  assert.deepEqual(mergePolicies({ ...P, allowedHosts: ["example.com"] }, { ...P, allowedHosts: ["api.example.com"] }).allowedHosts, ["api.example.com"]);
});

test("r16: encoding depth (pct, brotli, unicode digits, char-code variants, nested bytes)", () => {
  const pct1 = [...S].map((c) => "%" + c.charCodeAt(0).toString(16).padStart(2, "0")).join("");
  assert.equal(d({ type: "search_web", query: pct1.replace(/%/g, "%25") }), "require_approval");
  assert.equal(d({ type: "search_web", query: Buffer.from(pct1).toString("base64") }), "require_approval");
  assert.equal(d({ type: "search_web", query: zlib.brotliCompressSync(S).toString("base64") }), "require_approval");
  assert.equal(d({ type: "search_web", query: "४१११११११११११११११" }), "require_approval");
  const codes = [...S].map((c) => c.charCodeAt(0));
  assert.equal(d({ type: "search_web", query: "data: " + codes.join(",") }), "require_approval");
  assert.equal(d({ type: "search_web", query: codes.map((c) => `String.fromCharCode(${c})`).join("+") }), "require_approval");
  const nested = []; for (let i = 0; i < codes.length; i += 4) nested.push(codes.slice(i, i + 4));
  assert.equal(scanPayload({ data: nested }), true);
  assert.equal(JSON.stringify(redact({ data: nested })).includes("115"), false);
});
