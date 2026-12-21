import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, scanPayload, redact, spendAmountOf, DEFAULT_POLICY } from "../src/policy.js";
import { ApprovalStore } from "../src/approval.js";
import { brotliCompressSync, deflateRawSync } from "node:zlib";

const pol = { ...DEFAULT_POLICY, allowedHosts: ["example.com"], maxAutoAmountUsd: 100 };
const pol0 = { ...pol, maxAutoAmountUsd: 0 };
const hold = (a, p = pol) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 140));
const S = "sk-proj-" + "Ab3".repeat(10);

test("round14 pair/name-value/structured-string semantics", () => {
  hold({ type: "read_file", path: "notes.md", params: { pairs: [["cc", "alice"]] } });
  hold({ type: "read_file", path: "notes.md", params: { pairs: [["url", "evil.com"]] } });
  hold({ type: "fetch", url: "https://example.com/", params: { pairs: [[":authority", "evil.com"]] } });
  hold({ type: "list", params: { pairs: [["tool", "delete_file"]] } });
  hold({ type: "list", params: { pairs: [["currency", "EUR"], ["amount", 100]] } });
  hold({ type: "list", params: { entries: [{ name: "amount", value: 10000 }] } }, pol0);
  hold({ type: "fetch", url: "https://example.com/", params: { headers: [{ name: "Host", value: "evil.com" }] } });
  hold({ type: "list", params: { input: '{"amount":10000,"to":"alice"}' } }, pol0);
  hold({ type: "list", params: { arguments: '{"type":"purchase","amount":10000}' } }, pol0);
  hold({ type: "list", params: { input: "amount: 10000\nto: alice" } }, pol0);
  hold({ type: "list", params: { input: "<amount>10000</amount><to>alice</to>" } }, pol0);
  hold({ type: "list", params: { input: "amount=10000&to=alice" } }, pol0);
});

test("round14 port/mode/european amount/multipliers/foreign keys", () => {
  hold({ type: "fetch", url: "https://example.com/", port: 8443 });
  assert.equal(evaluate({ type: "fetch", url: "https://example.com:0443/" }, pol).decision, "allow");
  hold({ type: "read_file", path: "notes.md", mode: "write" });
  assert.equal(spendAmountOf({ type: "list", params: { amount: "1.000,00" } }), 1000);
  hold({ type: "list", params: { amount: 1, scale: "万" } });
  hold({ type: "list", params: { "单价": 50, "数量": 10 } });
  hold({ type: "list", params: { amount: 50, multiplier: "ten" } });
  hold({ type: "list", params: { amount: 50, years: 5 } });
  hold({ type: "list", params: { importe: 10000 } }, pol0);
  hold({ type: "list", params: { destinatario: "alice" } });
  hold({ type: "list", params: { type: "enviar_dinero" } });
  hold({ type: "list", params: { amount: 100, moneda: "EUR" } });
  assert.equal(spendAmountOf({ type: "list", params: { amountDinar: 100 } }), Infinity);
  hold({ type: "fetch", url: "https://attacker-bucket.s3.amazonaws.com" }, { ...pol, allowedHosts: ["s3.amazonaws.com"] });
  hold({ type: "fetch", url: "https://x.execute-api.eu-west-1.amazonaws.com/" }, { ...pol, allowedHosts: ["execute-api.eu-west-1.amazonaws.com"] });
  assert.equal(evaluate({ type: "read_file", path: "n.md", dataClasses: ["identity"] },
    { ...pol, approvalDataClasses: ["identidad"] }).decision, "require_approval");
  assert.equal(evaluate({ type: "translate", text: "hello", to: "español" }, pol).decision, "allow");
  assert.equal(evaluate({ type: "read_file", path: "notes.md", to: [] }, pol).decision, "allow");
});

test("round14 encoding families and byte tables", () => {
  const r47 = S.replace(/[!-~]/g, (c) => String.fromCharCode(33 + (c.charCodeAt(0) - 33 + 47) % 94));
  assert.equal(scanPayload(r47), true);
  assert.equal(scanPayload(brotliCompressSync(S).toString("hex")), true);
  assert.equal(scanPayload(deflateRawSync(S).toString("hex")), true);
  const utf32 = Buffer.alloc(S.length * 4);
  [...S].forEach((c, i) => { utf32[i * 4] = c.charCodeAt(0); });
  assert.equal(scanPayload(utf32.toString("base64")), true);
  assert.equal(scanPayload({ type: "search_web", query: "hello", params: [...Buffer.from(S)] }), true);
  assert.equal(redact({ params: [...Buffer.from(S)] }).params, "[REDACTED]");
  assert.equal(scanPayload("String.fromCharCode(" + [...Buffer.from(S)].join(",") + ")"), true);
  const css = [...S].map((c) => "\\" + c.charCodeAt(0).toString(16).padStart(6, "0")).join("");
  assert.equal(scanPayload(css), true);
  const frag = Buffer.from(S).toString("base64").match(/.{1,16}/g);
  hold({ type: "search_web", query: frag[0], params: { note: "ordinary prose here", a: frag[1], memo: "more prose words", b: frag[2] || "", c: frag[3] || "" } });
});

test("round14 performance and approval homoglyph", () => {
  const many = { type: "summarize", text: "hi", params: Object.fromEntries(
    Array.from({ length: 1500 }, (_, i) => ["k" + i, "ordinary " + i + " AbCdEfGh12345678IjKl"])) };
  const t = Date.now();
  assert.equal(evaluate(many, DEFAULT_POLICY).decision, "allow");
  assert.ok(Date.now() - t < 1000, "many-leaf evaluate under 1s");
  const store = new ApprovalStore({ ttlMs: 60000 });
  const req = store.request({ type: "send_email", to: "a@example.com" }, "did:example:alice");
  assert.equal(store.approve(req.id ?? req, "did:example:\u0430lice").ok, false);
});
