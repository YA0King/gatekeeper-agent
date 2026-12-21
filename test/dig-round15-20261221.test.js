import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, evaluateShadow, redact, scanPayload, DEFAULT_POLICY } from "../src/policy.js";
import { egressBytesOf } from "../src/gatekeeper.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com", "amazonaws.com", "on.aws", "azure.com"], maxAutoAmountUsd: 10 };
const d = (a, p = P) => evaluate(a, p).decision;

test("r15: parent-domain allowlist cannot approve tenant hosts", () => {
  assert.equal(d({ type: "fetch", url: "https://abc.execute-api.us-east-1.amazonaws.com/x" }), "require_approval");
  assert.equal(d({ type: "fetch", url: "https://abc.lambda-url.us-east-1.on.aws/x" }), "require_approval");
  assert.equal(d({ type: "fetch", url: "https://victim.cloudapp.azure.com/x" }), "require_approval");
  assert.equal(d({ type: "fetch", url: "https://example.com/x" }), "allow");
});

test("r15: amount representations and object keys as data", () => {
  assert.equal(d({ type: "payment", amount: [{ value: 10000 }] }), "require_approval");
  assert.equal(d({ type: "payment", params: [["amount", "10000", "EUR"]] }), "require_approval");
  assert.equal(d({ type: "payment", params: [[10000, "amount"]] }), "require_approval");
  assert.equal(d({ type: "payment", params: [{ k: "amount", v: 10000 }] }), "require_approval");
  assert.equal(d({ type: "search_web", query: "x", params: { "evil.com": "x" } }), "require_approval");
  assert.equal(d({ type: "payment", recipients: { alice: 10000 } }), "require_approval");
  assert.equal(d({ type: "fetch", host: 2130706433 }), "require_approval");
  assert.equal(d({ type: "fetch", params: [["callbackUrl", "https://evil.com"]] }), "require_approval");
});

test("r15: local/framework tool shapes are not network/unknown", () => {
  assert.equal(d({ type: "get_current_time" }), "allow");
  assert.equal(d({ type: "mcp__github__get_issue" }), "allow");
  assert.equal(d({ type: "filesystem.read_file", path: "notes.md" }), "allow");
  assert.equal(d({ tool: "read_file", path: "notes.md" }), "allow");
  assert.equal(d({ name: "read_file", arguments: { path: "notes.md" } }), "allow");
  assert.equal(d({ type: "calculate", expression: "pi*r^2" }), "allow");
  assert.equal(d({ type: "read_file", path: "src/auth/token.ts" }), "allow");
  assert.equal(d({ type: "read_file", path: "token.txt" }), "require_approval");
});

test("r15: byte-table decoded text gets full string scan; typed arrays binary", () => {
  const S = "sk-A1b2C3d4E5f6G7h8I9j0K1l2M3";
  const codes = [...("A".repeat(100) + S)].map((c) => c.charCodeAt(0));
  assert.equal(scanPayload({ params: codes }), true);
  assert.equal(JSON.stringify(redact({ params: codes })).includes("115"), false);
  const b64 = Buffer.from(S).toString("base64");
  const b64codes = [...b64].map((c) => c.charCodeAt(0));
  assert.equal(scanPayload({ params: b64codes }), true);
  assert.equal(redact({ x: new Int8Array([115, 107, 45]) }).x, "[REDACTED:binary]");
  assert.equal(redact({ x: new Float64Array([1, 2]) }).x, "[REDACTED:binary]");
});

test("r15: egress holes/dates/key-escapes counted; shadow deny->approval loosens", () => {
  assert.ok(egressBytesOf({ params: Array(9000) }) > 40000);
  assert.ok(egressBytesOf({ params: Array.from({ length: 900 }, () => new Date(0)) }) > 20000);
  const live = { ...DEFAULT_POLICY, denyActions: [...DEFAULT_POLICY.denyActions, "read_file"] };
  const cand = { ...DEFAULT_POLICY, approvalActions: [...DEFAULT_POLICY.approvalActions, "read_file"], allowActions: DEFAULT_POLICY.allowActions.filter((x) => x !== "read_file") };
  assert.equal(evaluateShadow({ type: "read_file", path: "notes.md" }, live, cand).wouldLoosen, true);
});
