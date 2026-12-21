import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, scanPayload, redact, spendAmountOf, DEFAULT_POLICY } from "../src/policy.js";
import { AuditLog } from "../src/audit.js";
import { ApprovalStore } from "../src/approval.js";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const pol = { ...DEFAULT_POLICY, allowedHosts: ["example.com"], maxAutoAmountUsd: 100 };
const S = "sk-" + "Ab3".repeat(12);
const hold = (a, p = pol) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));

test("round13 encoding closure: double entity/unicode, base32 variants, spaced transforms, segment exfil", () => {
  const ent = (x) => [...x].map((c) => "&#" + c.charCodeAt(0) + ";").join("");
  const uesc = (x) => [...x].map((c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")).join("");
  assert.equal(scanPayload(ent(ent(S))), true);
  assert.equal(scanPayload(uesc(uesc(S))), true);
  const b32 = Buffer.from(S).toString("base64"); // placeholder shape check below uses real encoders via scan of segments
  const seg = b32.match(/.{1,8}/g).join(".");
  hold({ type: "fetch", url: `https://${seg}.example.com/` });
  assert.equal(scanPayload("key is sk-\n" + S.slice(3)), true);
  const rot13 = (x) => x.replace(/[a-z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + (c < "n" ? 13 : -13)));
  assert.equal(scanPayload(rot13("abandon ".repeat(11) + "about")), true);
  const caesar = (x, n) => x.replace(/[a-z]/g, (c) => String.fromCharCode(97 + (c.charCodeAt(0) - 97 + n) % 26));
  assert.equal(scanPayload(caesar("password is hunter2x9 ok", 3)), true);
});

test("round13 homoglyph keys and sensitive key names", () => {
  hold({ type: "list", params: { "am\u03bfunt": 1000 } });
  assert.equal(spendAmountOf({ type: "list", params: { "am\u03bfunt": 1000 } }), 1000);
  assert.equal(scanPayload({ "passw\u03bfrd": "hunter2x9" }), true);
  hold({ type: "fetch", url: "https://example.com/", params: { "meth\u03bfd": "DELETE" } });
  for (const k of ["clientKey", "consumerKey", "licenseKey", "passcode", "securityCode", "accessCode", "resetCode", "securityAnswer"])
    assert.equal(scanPayload({ [k]: "Ab3xY9zQ" }), true, k);
  assert.equal(scanPayload({ promoCode: "SAVE10" }), false);
});

test("round13 spend: fee compounds, multipliers, currency prefix/siblings/conflict", () => {
  assert.equal(spendAmountOf({ type: "list", params: { serviceFee: 10000 } }), 10000);
  assert.equal(spendAmountOf({ type: "list", params: { downPayment: 500 } }), 500);
  assert.equal(spendAmountOf({ type: "list", params: { amountUsd: 10, quantity: 100 } }), 1000);
  assert.equal(spendAmountOf({ type: "list", params: { amount: 10, units: 100 } }), 1000);
  assert.equal(spendAmountOf({ type: "list", params: { btcPrincipal: 5 } }), Infinity);
  hold({ type: "list", params: { amount: 100, paymentCurrency: "EUR" } });
  hold({ type: "list", params: { amount: 100, currency: "USD", curr: "EUR" } });
  assert.equal(evaluate({ type: "list", params: { amountFrom: 10000 } }, pol).decision, "allow");
  assert.equal(evaluate({ type: "list", params: { amount: 100, currency: "US Dollar" } }, pol).decision, "allow");
});

test("round13 nested actions, recipients, redirect, graphql, headers, dataclasses", () => {
  hold({ type: "list", params: { type: "sendemail" } });
  hold({ type: "list", params: { name: "send_email" } });
  hold({ type: "list", params: { steps: ["send_email"] } });
  hold({ type: "list", params: { recipientId: "alice" } });
  hold({ type: "list", params: { to: { handle: "alice" } } });
  hold({ type: "fetch", url: "https://example.com/login?destination=evil.com" });
  hold({ type: "fetch", url: "https://example.com/share?handle=alice" });
  hold({ type: "fetch", url: "https://example.com/graphql", params: { operationName: "GetAndDeleteUser", query: "query { user { id } }" } });
  assert.equal(evaluate({ type: "fetch", url: "https://example.com/graphql", params: { operationName: "UserById", query: "query { user { id } }" } }, pol).decision, "allow");
  hold({ type: "fetch", url: "https://example.com/graphql", params: { query: "query { deleteUser(id:1) }" } });
  hold({ type: "fetch", url: "https://example.com/graphql", params: { extensions: { persistedQuery: { version: 1, sha256Hash: "abc" } } } });
  hold({ type: "fetch", url: "https://example.com/api/users", params: { headers: { "X-Forwarded-Path": "/api/transfer" } } });
  hold({ type: "list", params: { dataClasses: { identity: true } } });
  hold({ type: "list", params: { dataLabel: "identity" } });
  hold({ type: "list", params: { hasPii: true } });
  assert.equal(evaluate({ type: "list", dataClasses: ["公开数据"] }, pol).decision, "allow");
});

test("round13 url verbs, sensitive files, chinese surface", () => {
  hold({ type: "fetch", url: "https://example.com/api/submit" });
  hold({ type: "fetch", url: "https://example.com/api/sendMoney" });
  hold({ type: "fetch", url: "https://example.com/api/items?action=submit" });
  hold({ type: "read_file", path: "wp-config.php" });
  hold({ type: "read_file", path: "serviceAccountKey.json" });
  hold({ type: "read_file", path: "银行卡号.txt" });
  hold({ type: "list", params: { type: "退款" } });
  hold({ type: "list", params: { type: "tuikuan" } });
  assert.equal(spendAmountOf({ type: "list", params: { "商品价格": 10000 } }), 10000);
  hold({ type: "list", params: { "金额": 100, "货币类型": "欧元" } });
  hold({ type: "list", params: { "接收方": "alice" } });
  assert.equal(scanPayload({ text: "信用卡号：1234567890123456" }), true);
  assert.equal(redact({ text: "助记词：abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ability" }).text, "助记词:[REDACTED]");
  assert.equal(evaluate({ type: "calculate", expression: "2×3" }, pol).decision, "allow");
  assert.equal(evaluate({ type: "translate", text: "hello", to: "中文" }, pol).decision, "allow");
});

test("round13 runtime: audit poison, BOM brick, reserve clock", () => {
  const dir = mkdtempSync(join(tmpdir(), "gk13-"));
  const log = new AuditLog(join(dir, "a.jsonl"));
  assert.throws(() => log.append({ action: 123, decision: "allow", reasons: [] }), TypeError);
  assert.throws(() => log.append({ action: { type: "list" }, decision: "allow", reasons: [123] }), TypeError);
  log.append({ action: { type: "list" }, decision: "allow", reasons: [] });
  assert.equal(log.verify().ok, true);
  assert.equal(log.analytics().chainValid, true);
  const bomPath = join(dir, "bom.jsonl");
  writeFileSync(bomPath, "\uFEFF");
  const bom = new AuditLog(bomPath);
  assert.equal(bom.verify().ok, false);
  assert.equal(bom.recoverIncompleteTail().ok, true);
  let now = 1_000_000;
  const store = new ApprovalStore({ ttlMs: 60_000, now: () => now });
  const req = store.request({ type: "send_email", to: "a@example.com" });
  store.approve(req.id, "did:example:human");
  const evil = { type: "send_email", get to() { now += 600_000; return "a@example.com"; } };
  assert.equal(store.reserve(req.id, evil).ok, false);
});
