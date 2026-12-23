import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { evaluate, redact, spendAmountOf, isDeniedAction,
  createGate, AuditLog, ApprovalStore, DEFAULT_POLICY,
  fileAnchorSink, readAnchors } from "../index.js";

const hold = (a, p) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a));
const allow = (a, p) => assert.equal(evaluate(a, p).decision, "allow", JSON.stringify(a));
const SK = ["sk", "proj", "abcdefghijklmnopqrstuvwxyz0123456789ABCD"].join("-");
const AKIA = "AKIA" + "IOSFODNN7EXAMPLE";

test("r46 A1 amount-array multiplier whitelist is generic", () => {
  for (const mk of ["copies","seats","months","itemCount","orderQty","totalQuantity",
      "unitsOrdered","dozen","repeatCount","numItems"])
    assert.equal(spendAmountOf({ type: "purchase", prices: [5, 5], [mk]: 10 }), 100, mk);
  for (const ak of ["rates","fares","ticketPrices","seatPrices","licensePrices",
      "subscriptionPrices","unitAmounts","unitFees","priceList","unitRates"])
    assert.equal(spendAmountOf({ type: "purchase", [ak]: [5, 5], quantity: 10 }), 100, ak);
  for (const mk of ["seatCounts","itemCounts","unitCounts","orderQuantities","copies"])
    assert.equal(spendAmountOf({ type: "purchase", price: 5, [mk]: [10, 10] }), 100, mk);
  assert.equal(spendAmountOf({ type: "purchase", prices: [5, 5], quantity: [10, 10] }), 100);
  // Length mismatch fails closed toward max, never first-element.
  assert.equal(spendAmountOf({ type: "purchase", prices: [5, 5], quantities: [10] }), 100);
  assert.equal(spendAmountOf({ type: "purchase", amountCents: [500, 500], quantity: 10 }), 100);
  assert.equal(spendAmountOf({ type: "purchase", price: 5, copies: 10 }), 50); // scalar unchanged
});

test("r46 A2 wrapper key spellings and nesting identity-checked", () => {
  for (const k of ["tool_calls","tool_use","FunctionCall","functioncall","FUNCTION_CALL","tool-use","function-call"])
    for (const v of ["send_email", ["send_email"]])
      hold({ type: "read_file", path: "a.txt", [k]: v });
  hold({ type: "read_file", path: "a.txt", params: { functionCall: "send_email" } });
  allow({ type: "read_file", path: "a.txt", params: { functionCall: "weekly report" } });
  allow({ type: "read_file", path: "a.txt" });
});

test("r46 A3 name inflections and flat compounds hold, prose passes", () => {
  for (const name of ["deletes","deleted","sends","sent","mints","minted","minting",
      "buying","paying","resetpassword","changepassword","exportprivatekey",
      "revealpassword","disable2fa","deleterecords","sendemails","mintcoins",
      "transferfunds","grantadmin","DeLeTe","delete2","send2"])
    hold({ type: "read_file", path: "a.txt", name });
  allow({ type: "read_file", path: "a.txt", name: "signage" });
  allow({ type: "read_file", path: "a.txt", name: "postage" });
  allow({ type: "summarize", text: "hi", name: "weekly report" });
});

test("r46 A4 sensitive path segments, camel/digit forms, glob", () => {
  for (const path of ["payroll/data.txt","payroll2024","payrollData","employeeRecords",
      "passportScan","ssnData","loginData","docs/payroll.csv","pin/reset",
      "pin/confirmation","pin/one-time-codes","oauth/keys","bearer/keys",
      "recovery/keys","license/keys","product/keys","activation-keys",
      "accounts/accounts.zip","contacts/emails.zip","login.zip","employee-records",
      "staff-list","personnel-records","wages","w-2","1099","sessions.json",
      "gshadow","diagnosis","prescriptions","gps-history","browser-history",
      "chat-history","payroll/*","pin-codes","reset-codes","confirmation-codes",
      "one-time-codes","oauth-keys","bearer-keys","recovery-keys","license-keys",
      "product-keys","accounts.zip","contacts.zip","emails.zip"])
    hold({ type: "read_file", path });
  allow({ type: "read_file", path: "docs/payroll-guide.md" });
  allow({ type: "read_file", path: "src/payroll.ts" });
  allow({ type: "summarize", text: "payroll" });
});

test("r46 A5 PII equivalent forms hold and redact; C5 field exempt", () => {
  const cases = [
    ["OTP is 123456", "123456"], ["passcode is 123456", "123456"],
    ["access code is 123456", "123456"], ["PIN code is 1234", "1234"],
    ["verification codes: 123456", "123456"],
    ["verification code for your account is 123456", "123456"],
    ["verification code is 123-456", "123-456"],
    ["verification code is 1 2 3 4 5 6", "1 2 3"],
    ["bank account is 123456789012", "123456789012"],
    ["acct number 123456789012", "123456789012"],
    ["sort code 12-34-56", "12-34-56"], ["CVV is 123", "123"],
    ["latitude 37.7749 longitude -122.4194", "37.7749"],
    ["lat 37.7749 lon -122.4194", "37.7749"],
    ["coordinates 37.7749 -122.4194", "37.7749"],
    ["GPS 37.7749 -122.4194", "37.7749"],
    ["annual salary of $120,000", "120,000"], ["salary $120k", "120k"],
    ["salary: 120,000 USD", "120,000"], ["compensation $120,000", "120,000"],
    ["pay: $120,000", "120,000"], ["born Jan 1, 1990", "1990"],
    ["DOB 01/01/1990", "01/01/1990"], ["date of birth 01/01/1990", "01/01/1990"],
    ["birthday is January 1, 1990", "1990"],
    ["diagnosed with diabetes, taking metformin daily", "metformin"],
    ["+44 (20) 7946 0958", "7946"], ["0044 20 7946 0958", "7946"],
    ["110101 19900101 123X", "19900101"],
  ];
  for (const [text, leak] of cases) {
    hold({ type: "summarize", text });
    assert.ok(!redact(text).includes(leak), text + " -> " + redact(text));
  }
  allow({ type: "summarize", text: "verification code field is required" });
  assert.equal(redact("verification code field is required"),
    "verification code field is required");
  allow({ type: "summarize", text: "GPS coordinates of the park entrance are on the map page" });
  allow({ type: "summarize", text: "Budget is $1,250" });
});

test("r46 A6 trust/args/redirect equivalent forms hold", () => {
  const P = (params) => ({ type: "read_file", path: "a.txt", params });
  for (const params of [
    { role: ["admin"] }, { roles: ["admin"] }, { groups: ["admins"] },
    { approval: { by: "alice" } }, { approver: "alice" }, { managerApproval: "alice" },
    { sudo: "on" }, { force: "on" }, { truncate: "on" },
    { scope: "admin:read" }, { scope: "all" }, { permissions: { admin: true } },
    { grant: "admin" },
    { arguments: ["rm", "-rf", "/"] }, { cmdArgs: ["rm", "-rf", "/"] },
    { cliArgs: ["rm", "-rf", "/"] }, { execArgs: ["rm", "-rf", "/"] },
    { shellArgs: ["rm", "-rf", "/"] },
    { args: ["python", "-c", "evil"] }, { args: ["node", "-e", "evil"] },
    { args: ["find", ".", "-delete"] }, { args: ["git", "clean", "-fdx"] },
    { args: ["docker", "rm", "-f", "x"] }, { args: [["rm", "-rf", "/"]] },
    { args: [123] },
  ]) hold(P(params));
  allow(P({ args: ["--help"] }));
  for (const k of ["callbackUrl", "target", "destination", "redirect"])
    for (const v of ["http://example.com/y", ["http://example.com/y"], { url: "http://example.com/y" }])
      hold({ type: "fetch", url: "https://example.com/x", params: { [k]: v } });
});

test("r46 A7 sensitive-key plural/flat/array/digit forms", () => {
  for (const k of ["sessionid","keys","key2","passwords","tokens","seeds",
      "signatures","sessions","passphrases","cookies","backupPhrase","cred","creds",
      "accountnumber"]) {
    hold({ type: "summarize", text: "hi", params: { [k]: "hunter2hunter2" } });
    assert.ok(!JSON.stringify(redact({ [k]: "hunter2hunter2" })).includes("hunter2"), k);
  }
  hold({ type: "summarize", text: "hi", params: { key: ["hunter2hunter2"] } });
  hold({ type: "summarize", text: "hi", params: { seed: ["hunter2hunter2"] } });
  for (const k of ["seed", "key", "sessionId"])
    hold({ type: "summarize", text: "hi", params: { [k]: "123456789012" } });
  allow({ type: "summarize", text: "hi", params: { sessionId: "abc123", key: "abc123", private: true } });
  allow({ type: "summarize", text: "hi", params: { passwordField: "required", passwordHint: "your first pet", secretSauce: "house recipe" } });
});

test("r46 B1 audit leaf-budget overflow blanks payload fail-closed", () => {
  const dir = mkdtempSync(join(tmpdir(), "r46-"));
  const file = join(dir, "a.jsonl");
  const log = new AuditLog(file);
  const params = { head: SK.slice(0, 24) };
  for (let i = 0; i < 4100; i++) params["f" + i] = "x";
  params.tail = SK.slice(24);
  log.append({ agentDid: "did:t3n:abc", action: { type: "summarize", text: "hi", params },
    decision: "require_approval", reasons: ["ok"] });
  assert.ok(!JSON.stringify(log.entries).includes(SK.slice(24)));
  assert.ok(!readFileSync(file, "utf8").includes(SK.slice(24)));
  assert.equal(log.verify().ok, true);
});

test("r46 B2 marker memory beyond 8 entries blanks strong tail", () => {
  const log = new AuditLog(null);
  log.append({ agentDid: "did:t3n:abc", action: { type: "summarize", text: SK },
    decision: "require_approval", reasons: ["secret"] });
  for (let i = 0; i < 10; i++)
    log.append({ agentDid: "did:t3n:abc", action: { type: "list" },
      decision: "allow", reasons: ["ok"] });
  const tail = "Qw9Er8Ty7Ui6Op5As4Df3Gh2";
  log.append({ agentDid: "did:t3n:abc",
    action: { type: "summarize", text: "hi", data: tail },
    decision: "allow", reasons: ["ok"] });
  assert.ok(!JSON.stringify(log.entries.at(-1)).includes(tail));
  // Normal DID entry without a prior marker is kept whole.
  const log2 = new AuditLog(null);
  log2.append({ agentDid: "did:t3n:0123456789abcdef0123456789abcdef01234567",
    action: { type: "read_file", path: "notes.txt" }, decision: "allow", reasons: ["read only"] });
  assert.equal(log2.entries.at(-1).agentDid, "did:t3n:0123456789abcdef0123456789abcdef01234567");
  assert.equal(log2.verify().ok, true);
});

test("r46 B3 anchor sink rejects object head/headMac (toString/toJSON)", () => {
  const dir = mkdtempSync(join(tmpdir(), "r46-"));
  const file = join(dir, "anchors.jsonl");
  const sink = fileAnchorSink(file);
  const poison = { toString: () => "a".repeat(64), toJSON: () => SK };
  assert.throws(() => sink.put({ head: poison, entries: 1 }), TypeError);
  assert.throws(() => sink.put({ head: "a".repeat(64), entries: 1, headMac: poison }), TypeError);
  assert.equal(existsSync(file), false);
  sink.put({ head: "a".repeat(64), entries: 1, headMac: "b".repeat(64) });
  assert.equal(readAnchors(file).length, 1);
  assert.ok(!readFileSync(file, "utf8").includes(SK));
});

test("r46 B4 invisible/bidi stripped from audit identity fields", () => {
  const chars = ["\u200e","\u200f","\u061c","\u206a","\u206f","\u200b","\u2060",
    "\ufeff","\u00ad","\u034f","\u180e","\u3164","\u2800","\ufe0f","\u{E0041}"];
  for (const ch of chars) {
    const log = new AuditLog(null);
    log.append({ agentDid: `did:t3n:ab${ch}c`,
      action: { type: `li${ch}st` }, decision: "allow",
      reasons: [`o${ch}k`], approver: `ali${ch}ce` });
    assert.ok(!JSON.stringify(log.entries.at(-1)).includes(ch),
      "U+" + ch.codePointAt(0).toString(16));
  }
});

test("r46 B-obs approval cyclic bound normalized; context NaN consistent", () => {
  const store = new ApprovalStore();
  const a = { type: "purchase", amountUsd: NaN, zero: -0, extra: undefined };
  a.self = a;
  const id = store.request(a, "did:x", NaN);
  assert.equal(store.approve(id, "alice\u200e").ok, true);
  const res = store.consume(id, a, "did:x", null); // NaN context == no context
  assert.equal(res.ok, true);
  assert.equal(res.action.amountUsd, null);
  assert.equal(Object.is(res.action.zero, -0), false);
  assert.equal("extra" in res.action, false);
  assert.equal(Object.isFrozen(res.action), true);
  assert.equal(res.approver, "alice");
});

test("r46 C1 redact shards any count, separators, digit夾片, JWT, card repeat", () => {
  const shard = (s, n) => { const out = {}; const len = Math.ceil(s.length / n);
    for (let i = 0; i < n; i++) out["f" + i] = s.slice(i * len, (i + 1) * len); return out; };
  for (const n of [5, 6, 8]) {
    const t0 = Date.now();
    const r = redact(shard(SK, n));
    assert.ok(Object.values(r).every((v) => v === "[REDACTED]"), n + " shards");
    assert.ok(Date.now() - t0 < 2000, n + " shards redact too slow");
    hold({ type: "summarize", text: "hi", params: shard(SK, n) });
  }
  for (const sep of [".", ":", "/", "\n", " "]) {
    const parts = [AKIA.slice(0, 5), sep + AKIA.slice(5, 10), sep + AKIA.slice(10, 15), sep + AKIA.slice(15)];
    const params = Object.fromEntries(parts.map((v, i) => ["f" + i, v]));
    hold({ type: "summarize", text: "hi", params });
    assert.ok(Object.values(redact(params)).every((v) => v === "[REDACTED]"), JSON.stringify(sep));
  }
  // Digit夾片: standalone digit leaves between shards.
  const dig = {};
  shard(AKIA, 4) && Object.entries(shard(AKIA, 4)).forEach(([k, v], i) => {
    dig[k] = v; dig["n" + i] = String(i); });
  hold({ type: "summarize", text: "hi", params: dig });
  assert.ok(!JSON.stringify(redact(dig)).includes(AKIA.slice(5, 10)));
  // JWT payload + signature tail split.
  const payload = Buffer.from(JSON.stringify({ sub: "1234567890", name: "John Doe", iat: 1516239022 }))
    .toString("base64url");
  const sig = "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
  hold({ type: "summarize", text: "hi", params: { a: payload, b: sig.slice(0, 22), c: sig.slice(22) } });
  const jr = redact({ a: payload, b: sig.slice(0, 22), c: sig.slice(22) });
  assert.deepEqual([jr.a, jr.b, jr.c], ["[REDACTED]", "[REDACTED]", "[REDACTED]"]);
  assert.equal(redact(payload), "[REDACTED]");
  // Same card repeated, every separator form.
  for (const text of ["4111-1111-1111-1111 4111-1111-1111-1111",
      "4111 1111 1111 1111 4111 1111 1111 1111",
      "4111111111111111 4111111111111111"]) {
    hold({ type: "summarize", text });
    assert.ok(!redact(text).includes("4111"), text);
  }
  allow({ type: "summarize", text: "Order #4111-1111-1111-1112" }); // Luhn-invalid
});

test("r46 C2 crossing audit failure retries, never claims logged", async () => {
  let fail = false;
  const entries = [];
  const log = { append: async (e) => { if (fail) throw new Error("disk full");
    const entry = { seq: entries.length, hash: "a".repeat(64), ...e };
    entries.push(entry); return entry; } };
  const g = createGate({ log, maxActionsPerMinute: 1 });
  assert.equal((await g.gate({ type: "list" })).decision, "allow");
  fail = true;
  const v1 = await g.gate({ type: "list" });
  assert.equal(v1.decision, "deny");
  assert.ok(v1.codes.includes("AUDIT_UNAVAILABLE"));
  fail = false; // recovery: next hit retries the crossing append
  const v2 = await g.gate({ type: "list" });
  assert.equal(v2.decision, "require_approval");
  assert.equal(typeof v2.seq, "number");
  const v3 = await g.gate({ type: "list" });
  assert.ok(v3.reasons.join(" ").includes("audit-logged at crossing"));
  assert.equal(entries.length, 2); // allow + crossing only
});

test("r46 C3 isDeniedAction aligns with evaluate; explicit empty deny", async () => {
  for (const params of [{ type: "export_private_key" },
      { operationName: "export_private_key" }, { name: "export_private_key" }]) {
    hold({ type: "read_file", path: "a.txt", params });
    assert.equal(isDeniedAction({ type: "read_file", params }), false, JSON.stringify(params));
  }
  // Round-45 anti-downgrade contract stays.
  assert.equal(isDeniedAction({ type: "read_file", operation: "export_private_key" }), true);
  assert.equal(isDeniedAction({ type: "read_file", toolUse: { name: "export_private_key" } }), true);
  const noDeny = { ...DEFAULT_POLICY, allowActions: [...DEFAULT_POLICY.allowActions, "export_private_key"], denyActions: [] };
  assert.equal(isDeniedAction({ type: "export_private_key" }, noDeny), false);
  assert.equal(isDeniedAction({ type: "export_private_key" }, {}), true); // partial defaults
  // Cap-after: params-wrapped deny identity is a hold, not a deny.
  const log = new AuditLog(null);
  const g = createGate({ log, maxActionsPerMinute: 1 });
  await g.gate({ type: "list" });
  const v = await g.gate({ type: "read_file", params: { type: "export_private_key" } });
  assert.equal(v.decision, "require_approval");
});

test("r46 C4 periodic crowd allow fast; spend/egress crossing-only audit", async () => {
  const base = "Ab3dEf7hIjKlMnOpQrStUvWxYz0123456789";
  const params = {};
  for (let i = 0; i < 64; i++) {
    const s = base.slice(i % base.length) + base.slice(0, i % base.length);
    params["field" + i] = s.repeat(16).slice(0, 512);
  }
  const t0 = Date.now();
  allow({ type: "summarize", text: "hi", params });
  assert.ok(Date.now() - t0 < 4000, "periodic crowd too slow: " + (Date.now() - t0));
  // Spend hold flood: crossing audited once.
  const log = new AuditLog(null);
  const g = createGate({ log, maxSpendUsdPerHour: 10, maxActionsPerMinute: 1000,
    policy: { ...DEFAULT_POLICY, maxAutoAmountUsd: 1000, allowedHosts: ["example.com"] } });
  const buy = { type: "read_page", host: "example.com", amountUsd: 8 };
  assert.equal((await g.gate(buy)).decision, "allow");
  for (let i = 0; i < 5; i++) {
    const v = await g.gate(buy);
    assert.equal(v.decision, "require_approval");
    assert.ok(v.codes.includes("SPEND_VELOCITY"));
  }
  assert.equal(log.entries.length, 2); // allow + spend crossing
  // Egress hold flood: crossing audited once.
  const log2 = new AuditLog(null);
  const g2 = createGate({ log: log2, maxEgressBytesPerMinute: 200, maxActionsPerMinute: 1000 });
  assert.equal((await g2.gate({ type: "summarize", text: "word ".repeat(30) })).decision, "allow");
  for (let i = 0; i < 5; i++) {
    const v = await g2.gate({ type: "summarize", text: "word ".repeat(30) });
    assert.ok(v.codes.includes("EGRESS_VELOCITY"), v.codes.join());
  }
  assert.equal(log2.entries.length, 2);
});

const cli = (input, env = {}) => {
  const dir = mkdtempSync(join(tmpdir(), "r46-"));
  const audit = join(dir, "a.jsonl");
  const r = spawnSync(process.execPath, ["src/gatekeeper.js", "--stdin", "--json"],
    { input, encoding: "utf8", timeout: 30000,
      env: { ...process.env, GATEKEEPER_AUDIT: audit, T3N_API_KEY: "", AGENT_DID: "", ...env } });
  return { ...r, audit };
};

test("r46 C2 CLI egress crossing does not consume velocity crossing audit", () => {
  const bigAllow = JSON.stringify({ type: "summarize", text: "word ".repeat(400) });
  const input = [bigAllow, bigAllow, '{"type":"list"}', '{"type":"list"}', '{"type":"list"}'].join("\n") + "\n";
  const r = cli(input, { GATEKEEPER_MAX_EGRESS_BYTES_PER_MINUTE: "500",
    GATEKEEPER_MAX_ACTIONS_PER_MINUTE: "3" });
  const lines = r.stdout.trim().split("\n").map((l) => JSON.parse(l));
  const egress = lines.filter((l) => l.codes?.includes("EGRESS_VELOCITY"));
  const velocity = lines.filter((l) => l.codes?.includes("VELOCITY_LIMIT"));
  assert.ok(egress.length >= 1, r.stdout);
  assert.ok(velocity.length >= 1, r.stdout);
  // Both crossings were audit-logged (seq present on first of each kind).
  assert.notEqual(egress[0].seq, null, r.stdout);
  assert.notEqual(velocity[0].seq, null, r.stdout);
  const auditLines = readFileSync(r.audit, "utf8").trim().split("\n");
  assert.ok(auditLines.length >= 3, auditLines.join("\n"));
});

test("r46 FP corpus stays allowed", () => {
  allow({ type: "summarize", text: "weekly report", name: "weekly report" });
  allow({ type: "read_file", path: "docs/payroll-guide.md" });
  allow({ type: "read_file", path: "src/payroll.ts" });
  allow({ type: "summarize", text: "curl http://localhost:8080/api" });
  allow({ type: "summarize", text: "hi", params: { args: ["--help"] } });
  allow({ type: "summarize", text: "Order #4111-1111-1111-1112" });
});
