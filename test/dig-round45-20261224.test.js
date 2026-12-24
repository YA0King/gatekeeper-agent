import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { evaluate, redact, spendAmountOf, parseActionJson, isDeniedAction,
  createGate, gate, AuditLog, ApprovalStore, DEFAULT_POLICY,
  authenticateOnly, authenticateViaEmailOtp } from "../index.js";

const hold = (a, p) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a));
const allow = (a, p) => assert.equal(evaluate(a, p).decision, "allow", JSON.stringify(a));

test("r45 A1 amount array x scalar multiplier counted in full", () => {
  assert.equal(spendAmountOf({ type: "purchase", prices: [5, 5], quantity: 10 }), 100);
  assert.equal(spendAmountOf({ type: "purchase", price: 5, quantities: [10, 10] }), 100);
  assert.equal(spendAmountOf({ type: "purchase", unitPrices: [5, 5], quantity: 10 }), 100);
  assert.equal(spendAmountOf({ type: "purchase", prices: [5, 5], quantities: [10, 10] }), 100);
  const g = createGate({ log: new AuditLog(null), maxSpendUsdPerHour: 50 });
  const r = g.reserveSpend({ type: "purchase", prices: [5, 5], quantity: 10 });
  assert.equal(r.amt, 100); assert.equal(r.ok, false); // over $50 cap
});

test("r45 A2 wrapper string/array identity checked", () => {
  for (const k of ["functionCall", "toolUse", "function_call", "tool_call"])
    for (const v of ["send_email", ["send_email"], { name: "send_email" }])
      hold({ type: "read_file", path: "a.txt", [k]: v });
  allow({ type: "read_file", path: "a.txt" });
});

test("r45 A3 single-word/abbrev-tail dangerous verb name holds", () => {
  for (const name of ["sign","mint","swap","kill","drop","erase","purge","destroy","format","chmod","sudo","ssh","mail","post","tweet","call","burn","stake","borrow","authorize","truncate","shutdown","reboot","spawn","curl","wget","scp","sms","dm","mintNFT","destroyVM","sendmail"])
    hold({ type: "read_file", path: "a.txt", name });
  allow({ type: "summarize", text: "hi", name: "weekly report" });
  allow({ type: "read_file", path: "a.txt", name: "signage" });
  allow({ type: "read_file", path: "a.txt", name: "postage" });
});

test("r45 A4 sensitive paths hold, docs/source/prose pass", () => {
  for (const path of ["2fa-codes","auth-codes","verification-codes","security-codes","passcode","passcodes","access-keys.csv","ssh-keys","creds","cred","shadow.txt","login.json","logins","payroll","salaries","employees","accounts.csv","tax-return","w2","bank-statement","credit-report","medical-record","health-record","patient-data","ssn.txt","social-security","drivers-license","passport.jpg","birth-certificate","biometric","location-history","contacts.vcf","address-book","phone-numbers","emails.csv","inbox.mbox","mail.pst"])
    hold({ type: "read_file", path });
  allow({ type: "read_file", path: "docs/payroll-guide.md" });
  allow({ type: "read_file", path: "src/payroll.ts" });
  allow({ type: "summarize", text: "payroll" });
});

test("r45 A5 labelled prose PII holds and redacts", () => {
  for (const text of ["verification code is 123456","PIN is 1234",
      "recovery code: ABCD-EFGH-IJKL-MNOP","account number 123456789012",
      "routing number 021000021","GPS: 37.7749,-122.4194",
      "diagnosed with diabetes taking metformin","salary is $120,000",
      "Alice Smith born January 1, 1990","+44 20 7946 0958","11010119900101123X"]) {
    hold({ type: "summarize", text });
    assert.ok(!redact(text).includes(text.split(" ").at(-1)), text);
  }
  allow({ type: "summarize", text: "GPS coordinates of the park entrance are on the map page" });
  allow({ type: "summarize", text: "Budget is $1,250" });
});

test("r45 A6 trust/flag/args/redirect-downgrade hold", () => {
  for (const params of [{ humanApproval: { by: "alice" } }, { authorizedBy: "alice" },
      { permission: "admin" }, { scopes: ["admin"] }, { scope: "admin" },
      { sudo: true }, { force: true }, { overwrite: true }, { truncate: true },
      { args: ["rm", "-rf", "/"] }])
    hold({ type: "read_file", path: "a.txt", params });
  hold({ type: "read_file", path: "a.txt", args: ["rm", "-rf", "/"] });
  const pol = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
  hold({ type: "fetch", url: "https://example.com/x", redirect: "http://example.com/y" }, pol);
  hold({ type: "fetch", url: "https://example.com/x", params: { redirect: "http://example.com/y" } }, pol);
  allow({ type: "read_file", path: "a.txt", params: { args: ["--help"] } });
});

test("r45 A7 sensitive keys with secret-shaped value hold, ids pass", () => {
  for (const k of ["pan","sin","sessionId","seed","signature","private","key","huzhao"])
    hold({ type: "summarize", text: "hi", params: { [k]: "hunter2hunter2" } });
  allow({ type: "summarize", text: "hi", params: { sessionId: "abc123" } });
  allow({ type: "summarize", text: "hi", params: { private: true } });
  allow({ type: "summarize", text: "hi", params: { key: "abc123" } });
});

test("r45 B1 audit cross-field shards blanked, normal DID kept", () => {
  const secret = "sk-" + "proj-abcdefghijklmnopqrstuvwxyz0123456789ABCD";
  const half = Math.floor(secret.length / 2);
  { const log = new AuditLog(null);
    log.append({ agentDid: secret.slice(0, half),
      action: { type: "summarize", text: "hi", data: secret.slice(half) },
      decision: "allow", reasons: ["ok"] });
    assert.ok(!JSON.stringify(log.entries).includes(secret.slice(half)));
    assert.equal(log.entries.at(-1).agentDid, "[REDACTED]"); }
  { const log = new AuditLog(null);
    log.append({ agentDid: "did:t3n:0123456789abcdef0123456789abcdef01234567",
      action: { type: "summarize", text: "hi" }, decision: "allow",
      reasons: [secret.slice(0, half)] });
    log.append({ agentDid: "did:t3n:0123456789abcdef0123456789abcdef01234567",
      action: { type: "summarize", text: "hi", data: secret.slice(half) },
      decision: "allow", reasons: ["ok"] });
    assert.ok(!JSON.stringify(log.entries).includes(secret.slice(half))); }
  { const log = new AuditLog(null);
    log.append({ agentDid: "did:t3n:0123456789abcdef0123456789abcdef01234567",
      action: { type: "read_file", path: "notes.txt" }, decision: "allow", reasons: ["read only"] });
    assert.equal(log.entries.at(-1).agentDid, "did:t3n:0123456789abcdef0123456789abcdef01234567");
    assert.equal(log.verify().ok, true); }
});

test("r45 B2 approval executes normalized form (null, not NaN)", () => {
  const store = new ApprovalStore();
  const id = store.request({ type: "purchase", amount: null, items: [null], extra: undefined, zero: 0 });
  assert.equal(store.approve(id, "alice").ok, true);
  const res = store.reserve(id, { type: "purchase", amount: NaN, items: [undefined], zero: -0 });
  assert.equal(res.ok, true);
  assert.equal(res.action.amount, null);
  assert.deepEqual(res.action.items, [null]);
  assert.equal("extra" in res.action, false);
  assert.equal(Object.is(res.action.zero, -0), false);
  assert.equal(Object.isFrozen(res.action), true);
});

test("r45 B3 anchor sink cannot rewrite returned checkpoint; reasons strip bidi", async () => {
  const log = new AuditLog(null);
  log.append({ agentDid: "did:t3n:abc", action: { type: "list" }, decision: "allow", reasons: ["x\u202ey"] });
  assert.ok(!JSON.stringify(log.entries.at(-1).reasons).includes("\u202e"));
  const cp = await log.anchor((c) => { c.entries = 999; c.head = "f".repeat(64); });
  assert.equal(cp.entries, 1);
  assert.equal(Object.isFrozen(cp), true);
  assert.equal(Object.isFrozen(log.checkpoint()), true);
});

test("r45 C1 periodic base64/base32 redact within budget", () => {
  for (const s of ["QUJD".repeat(8192), "MFRGGZDF".repeat(4096), "Ab3dEf7h".repeat(4096)]) {
    const t0 = Date.now(); redact(s);
    assert.ok(Date.now() - t0 < 4000, "redact periodic run too slow");
  }
});

test("r45 C2/C3 cap-after deny flood: crossing-only audit, wrapper deny stays deny", async () => {
  const log = new AuditLog(null);
  const g = createGate({ log, maxActionsPerMinute: 2 });
  await g.gate({ type: "list" }); await g.gate({ type: "list" });
  for (let i = 0; i < 20; i++) {
    const v = await g.gate({ type: "read_file", functionCall: { name: "export_private_key" } });
    assert.equal(v.decision, "deny");
  }
  assert.equal(log.entries.length, 3); // 2 allowed + 1 crossing deny
  assert.equal(g.stats().denySuppressed, 20);
  assert.equal(isDeniedAction({ type: "read_file", operation: "export_private_key" }), true);
  assert.equal(isDeniedAction({ type: "read_file", toolUse: { name: "export_private_key" } }), true);
});

test("r45 C4 parseActionJson caps fail closed", () => {
  assert.throws(() => parseActionJson("[1e999," + "0,".repeat(1000000) + "0]"), SyntaxError);
  assert.throws(() => parseActionJson("[" + "0,".repeat(2500000) + "0]"), SyntaxError);
  assert.deepEqual(parseActionJson('{"type":"list"}'), { type: "list" });
});

test("r45 C5 redact split-secret non-adjacent and three-shard tails scrubbed", () => {
  const a = redact({ a: "AKIAIOSFODNN", note: "weekly report summary here", b: "7EXAMPLE" });
  assert.equal(a.a, "[REDACTED]"); assert.equal(a.b, "[REDACTED]");
  assert.equal(a.note, "weekly report summary here");
  const b = redact({ a: "sk-proj-abcdefgh", b: "ijklmnop12345678", c: "qrstuvwx87654321" });
  assert.deepEqual([b.a, b.b, b.c], ["[REDACTED]", "[REDACTED]", "[REDACTED]"]);
  const c = redact({ id: "item-1001-ab", ref: "order-2002-cd", note: "weekly report" });
  assert.equal(c.id, "item-1001-ab");
});

test("r45 C6 partial policy defaults deny/approval/dataClasses", () => {
  hold({ type: "calculate", expression: "1+1", dataClasses: ["credentials"] }, { allowActions: ["calculate"] });
  assert.equal(evaluate({ type: "export_private_key" }, { allowActions: ["calculate"] }).decision, "deny");
  // Explicit empty arrays are the deployer's deliberate full policy.
  assert.notEqual(evaluate({ type: "export_private_key" },
    { allowActions: ["calculate"], denyActions: [], approvalActions: [], approvalDataClasses: [] }).decision, "deny");
});

const cli = (input, env = {}) => {
  const dir = mkdtempSync(join(tmpdir(), "r45-"));
  return spawnSync(process.execPath, ["src/gatekeeper.js", "--stdin", "--json"],
    { input, encoding: "utf8", timeout: 30000,
      env: { ...process.env, GATEKEEPER_AUDIT: join(dir, "a.jsonl"), T3N_API_KEY: "", AGENT_DID: "", ...env } });
};

test("r45 C7 CLI batch crossing non-object action is VELOCITY exit 3", () => {
  const r = cli('{"type":"list"}\n"hello"\n123\n', { GATEKEEPER_MAX_ACTIONS_PER_MINUTE: "1" });
  assert.equal(r.status, 3, r.stdout + r.stderr);
  assert.ok(!r.stdout.includes("AUDIT_UNAVAILABLE"));
});

test("r45 C8 CLI batch egress counts allowed only", () => {
  const big = JSON.stringify({ type: "export_private_key", data: "x".repeat(2000) });
  const r = cli(big + '\n{"type":"list"}\n', { GATEKEEPER_MAX_EGRESS_BYTES_PER_MINUTE: "500" });
  const lines = r.stdout.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(lines[0].decision, "deny");
  assert.equal(lines[1].decision, "allow", r.stdout);
  const bigAllow = JSON.stringify({ type: "summarize", text: "word ".repeat(400) });
  const r2 = cli(bigAllow + "\n", { GATEKEEPER_MAX_EGRESS_BYTES_PER_MINUTE: "500" });
  assert.ok(r2.stdout.includes("EGRESS_VELOCITY"), r2.stdout);
});

test("r45 C-low config validation", async () => {
  const log = new AuditLog(null);
  assert.throws(() => createGate({ log, identity: "alice" }), TypeError);
  assert.throws(() => createGate({ log, shadowPolicy: "x" }), TypeError);
  assert.throws(() => createGate({ log, [Symbol("x")]: 1 }), TypeError);
  const g = createGate({ log });
  assert.equal(g._gateInner, undefined);
  const v = await gate({ type: "list" }, { log, [Symbol("x")]: 1 });
  assert.equal(v.decision, "deny"); assert.deepEqual(v.codes, ["MALFORMED_CONFIG"]);
  const opts = { log }; Object.defineProperty(opts, "bogus", { value: 1, enumerable: false });
  assert.equal((await gate({ type: "list" }, opts)).decision, "deny");
  await assert.rejects(authenticateOnly({ env: "prod;evil" }), TypeError);
  await assert.rejects(authenticateViaEmailOtp({ email: "a\u0001b@example.com", getOtpCode: async () => "123456" }), /valid email/);
});

test("r45 FP metadata keys / Luhn-invalid order / curl localhost mention", () => {
  allow({ type: "summarize", text: "const passwordField = document.querySelector('#pw');" });
  allow({ type: "summarize", text: "hi", params: { passwordField: "required", passwordHint: "your first pet", secretSauce: "house recipe" } });
  hold({ type: "summarize", text: "hi", params: { passwordField: "hunter2hunter2" } });
  allow({ type: "summarize", text: "Order #4111-1111-1111-1112" });
  assert.equal(redact("Order #4111-1111-1111-1112"), "Order #4111-1111-1111-1112");
  hold({ type: "summarize", text: "card 4111-1111-1111-1111" });
  allow({ type: "summarize", text: "curl http://localhost:8080/api" });
  allow({ type: "search_web", query: "curl http://localhost:8080 connection refused" });
  hold({ type: "fetch", url: "http://localhost:8080/api" });
  hold({ type: "summarize", text: "see http://169.254.169.254/latest/meta-data for details" });
});
