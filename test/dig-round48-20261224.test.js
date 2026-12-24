import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, redact, scanPayload, spendAmountOf, mergePolicies, isPrivateHost, DEFAULT_POLICY, AuditLog } from "../index.js";
const P50 = { ...DEFAULT_POLICY, maxAutoAmountUsd: 50, allowedHosts: ["example.com"] };
const hold = (a, p) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a));
const allow = (a, p) => assert.equal(evaluate(a, p).decision, "allow", JSON.stringify(a));

test("r48 preliminary: confusable sigma/key tokens/KV terminator/merge empty/currency plurals", () => {
  hold({ type: "summarize", text: "jwt: abcdefghij1234567890" });
  assert.notEqual(redact("psk=abcdefghij1234567890;other=1"), "psk=abcdefghij1234567890;other=1");
  const m = mergePolicies({ maxAutoAmountUsd: 1000 }, { denyActions: ["", " "] });
  assert.ok(m.maxAutoAmountUsd <= DEFAULT_POLICY.maxAutoAmountUsd, JSON.stringify(m));
  for (const x of [{ bitcoins: 1 }, { ethers: 1 }, { solanas: 1 }, { dogecoins: 100 }, { grand: 100 }])
    assert.equal(spendAmountOf({ type: "summarize", text: "hi", params: x }), Infinity, JSON.stringify(x));
});

test("r48 audit frag: short/lowercase/key/cross-entry shards blanked", () => {
  const body = "Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789ABCD";
  const trial = (entries) => { const l = new AuditLog(); for (const a of entries) l.append({ action: a, decision: "allow", reasons: [], agentDid: "did:test" }); return JSON.stringify(l.entries.map((e) => e.action)); };
  assert.ok(!trial([{ type: "x", a: body.slice(0, 8), b: body.slice(8, 16), c: body.slice(16, 24), d: body.slice(24) }]).includes(body.slice(24)));
  assert.ok(!trial([{ type: "x", a: body.toLowerCase().slice(0, 20), b: body.toLowerCase().slice(20) }]).includes(body.toLowerCase().slice(20)));
  assert.ok(!trial([{ type: "x", [body.slice(0, 20)]: 1, [body.slice(20)]: 2 }]).includes(body.slice(20)));
  const cross = trial([{ type: "x", a: body.slice(0, 10) }, { type: "x", a: body.slice(10, 20) }, { type: "x", a: body.slice(20) }]);
  assert.ok(!cross.includes(body.slice(20)), cross); // tail blanked; head already in chain (documented residual)
  assert.ok(trial([{ type: "read_file", path: "docs/guide.md", note: "weekly report", id: "abc123" }]).includes("weekly report"));
});

test("r48 SSRF embedded IP anywhere", () => {
  for (const h of ["example.127.0.0.1.com", "example.127-0-0-1.com", "0x7f000001.example.com",
    "2130706433.example.com", "017700000001.example.com", "127.1.example.com",
    "1.0.0.127.in-addr.arpa", "10.0.0.1.example.com"])
    assert.equal(isPrivateHost(h), true, h);
  for (const h of ["example.com", "123.example.com", "8.8.8.8.example.com"])
    assert.equal(isPrivateHost(h), false, h);
});

test("r48 path singular/plural", () => {
  for (const p of ["customer.sql", "employee.csv", "user.csv", "wallets.dat", "seeds.txt",
    "mnemonics.txt"])
    hold({ type: "read_file", path: p });
  allow({ type: "read_file", path: "schema.sql" });
  allow({ type: "read_file", path: "~/Downloads/invoice.pdf" });
  allow({ type: "read_file", path: "docs/payroll-guide.md" });
});

test("r48 amount scale variants", () => {
  const cases = { amountTens: 20, amountDozens: 24, amountGross: 288, amountLakhs: 200000,
    amountCrores: 20000000, amountQian: 2000, amountBai: 200, amountShi: 20,
    amountTrillions: 2e12, amountThousandUsd: 2000, amountUsdThousands: 2000,
    amountKUsd: 2000, amountUsdK: 2000 };
  for (const [k, v] of Object.entries(cases))
    assert.equal(spendAmountOf({ type: "pay", [k]: 2 }), v, k);
});
