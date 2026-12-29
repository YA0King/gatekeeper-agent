import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, spendAmountOf, redact, DEFAULT_POLICY, ApprovalStore, AuditLog } from "../index.js";
const P = { ...DEFAULT_POLICY, maxAutoAmountUsd: 50, allowedHosts: ["example.com"] };
const hold = (a) => assert.notEqual(evaluate(a, P).decision, "allow", JSON.stringify(a).slice(0, 120));

test("r49 spend: usd-suffixed unit/period amounts count in full", () => {
  assert.equal(spendAmountOf({ type: "purchase", unitPriceUsd: 10, quantity: 10 }), 100);
  assert.equal(spendAmountOf({ type: "purchase", monthlyUsd: 10, months: 12 }), 120);
  assert.equal(spendAmountOf({ type: "purchase", annualUsd: 120 }), 120);
  assert.equal(spendAmountOf({ type: "purchase", subscriptionUsd: 30, months: 12 }), 360);
});
test("r49 amount: currency words, scale words, valued units", () => {
  for (const params of [{ kroner: 1000000 }, { toman: 1000000000 }, { xpf: 1000000 },
    { amountMan: 2 }, { amountOku: 2 }, { amountMyriad: 2 }, { shares: 10000 },
    { stocks: 10000 }, { miles: 1000000 }, { robux: 1000000 }])
    hold({ type: "summarize", text: "hi", params });
  assert.equal(spendAmountOf({ type: "summarize", params: { amountMan: 2 } }), 20000);
});
test("r49 sensitive paths: plural/stem forms", () => {
  for (const path of ["credit_cards.csv", "seed_phrases.txt", "keys.csv", "bank_account.csv",
    "iban.txt", "passphrases.txt", "hashes.txt", "mysql_dump.sql", "pii.csv",
    "paystubs.pdf", "customer_list.csv", "transactions.csv", "ssh_config"])
    hold({ type: "read_file", path });
  assert.equal(evaluate({ type: "read_file", path: "docs/guide.md" }, P).decision, "allow");
});
test("r49 mnemonic separator variants hold and redact", () => {
  const words = [...Array(11).fill("abandon"), "about"];
  for (const sep of ["_", ".", "-", ":", "•", "+"]) {
    const phrase = words.join(sep);
    hold({ type: "summarize", text: phrase });
    assert.ok(!redact(phrase).includes("abandon"), sep);
  }
});
test("r49 labelled PII redacts numeric and MAC/IP forms", () => {
  const out = redact({ phone: 4155550132, salary: 120000, macAddress: "00:1B:44:11:3A:B7", ipAddress: "2001:db8::1" });
  assert.deepEqual(Object.values(out), ["[REDACTED]", "[REDACTED]", "[REDACTED]", "[REDACTED]"]);
});
test("r49 vendor prefixes hold", () => {
  hold({ type: "summarize", text: "django-insecure-Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789" });
  hold({ type: "summarize", text: "phc_Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789ABCD" });
  assert.equal(evaluate({ type: "summarize", text: "hello world" }, P).decision, "allow");
});
test("r49 wide shared DAG redacts/audits within budget", () => {
  let node = { x: "hi" }; for (let i = 0; i < 6; i++) node = Array(10).fill(node);
  const t0 = Date.now();
  assert.equal(redact({ type: "summarize", text: "hi", data: node }), "[REDACTED:oversized]");
  const log = new AuditLog(null);
  log.append({ agentDid: "did:x", action: { type: "summarize", text: "hi", data: node }, decision: "allow", reasons: ["ok"] });
  assert.ok(Date.now() - t0 < 3000, "DAG redact+audit bounded");
});
test("r49 approval per-agent quota is DID-case-normalized", () => {
  const s = new ApprovalStore(60000, { maxPending: 100 });
  let accepted = 0;
  for (let i = 0; i < 15; i++) {
    if (s.request({ type: "send_email", n: i }, "did:example:agent1").ok !== false) accepted++;
    if (s.request({ type: "send_email", n: 100 + i }, "DID:EXAMPLE:AGENT1").ok !== false) accepted++;
  }
  assert.ok(accepted <= 10, `accepted ${accepted} > per-agent cap 10`);
});
