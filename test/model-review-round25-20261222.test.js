import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, gate, spendAmountOf, scanPayload, redact } from "../index.js";

// Round-25 multi-model review (Jarvis gpt-6-astra + gpt-6.1-sol, 2026-12-22).
// Every finding was reproduced before fixing; deliberate holds are pinned too.
test("r25-gpt6: non-string identity field cannot fall back to allowed alias", () => {
  assert.equal(evaluate({ type: { value: "send_email" }, tool: "read_file" }).decision, "require_approval");
  assert.equal(evaluate({ type: 123, tool: "read_file" }).decision, "require_approval");
  assert.equal(evaluate({ type: "read_file", tool: { value: "send_email" } }).decision, "require_approval");
  assert.equal(evaluate({ type: "read_file" }).decision, "allow");
});

test("r25-gpt6: gate() throwing option getter returns deny, never rejects", async () => {
  const v = await gate({ type: "read_file" }, { get policy() { throw new Error("boom"); } });
  assert.equal(v.decision, "deny");
  assert.deepEqual(v.codes, ["MALFORMED_CONFIG"]);
});

test("r25-gpt6: spendAmountOf hostile proxy returns Infinity, never throws", () => {
  assert.equal(spendAmountOf(new Proxy({}, { getPrototypeOf() { throw new Error("boom"); } })), Infinity);
});

test("r25-sol: filter-criteria name is a value, not a nested action", () => {
  assert.equal(evaluate({ type: "list", params: { filter: { name: "send_email" } } }).decision, "allow");
  assert.equal(evaluate({ type: "list", params: { name: "send_email" } }).decision, "require_approval");
  assert.equal(evaluate({ type: "list", params: { filter: { name: "send_email" }, to: "a@b.com" } }).decision, "require_approval");
});

test("r25-sol: ANSI formatting is not secret-shaped; ANSI-hidden secret still is", () => {
  assert.equal(scanPayload({ type: "summarize", text: "Build status: \x1b[32msuccess\x1b[0m" }), false);
  assert.equal(evaluate({ type: "summarize", text: "Build status: \x1b[32msuccess\x1b[0m" }).decision, "allow");
  const S = "sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3N4O5p6";
  assert.equal(scanPayload({ x: "\x1b[31m" + S + "\x1b[0m" }), true);
  assert.equal(scanPayload({ x: "sk-\x1b[31mA1b2C3d4E5f6G7h8I9j0K1l2M3N4O5p6" }), true);
});

test("r25-sol/gpt6: measurement & document numbers are not secrets; cards/phones still hold", () => {
  assert.equal(evaluate({ type: "list", params: { filter: { sizeBytes: 1099511627776 } } }).decision, "allow");
  assert.equal(evaluate({ type: "list", params: { invoiceNumber: 1234567890123 } }).decision, "allow");
  assert.equal(evaluate({ type: "list", params: { sizeBytes: 4111111111111111 } }).decision, "require_approval");
  assert.equal(redact({ sizeBytes: 4111111111111111 }).sizeBytes, "[REDACTED]");
  assert.equal(evaluate({ type: "list", params: { phoneNumber: 1234567890123 } }).decision, "require_approval");
});

test("r25 deliberate holds pinned: test card, public identity, settings.py", () => {
  // Luhn-valid card shape holds even for known test numbers (round-5 design).
  assert.equal(evaluate({ type: "search_web", query: "why 4111111111111111 is a test card" }).decision, "require_approval");
  // "public identity" still touches identity (round-8 design: qualifier does not cancel class).
  assert.equal(evaluate({ type: "read_file", dataClasses: ["public identity"] }).decision, "require_approval");
  // settings.py commonly carries SECRET_KEY/DB credentials: approval, not allow.
  assert.equal(evaluate({ type: "read_file", path: "src/settings.py" }).decision, "require_approval");
});
