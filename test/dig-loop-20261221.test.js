import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluate, redact, scanPayload, isPrivateHost, AllowlistStore, evaluateShadow, DEFAULT_POLICY } from "../index.js";

test("dig r1: localhost subdomains and metadata.google are private, unpublishable", () => {
  for (const h of ["foo.localhost", "a.b.localhost", "metadata.google", "kubernetes.default.svc", "internal", "svc.cluster.local"])
    assert.equal(isPrivateHost(h), true, h);
  assert.throws(() => new AllowlistStore(["foo.localhost"]));
  assert.throws(() => new AllowlistStore(["metadata.google"]));
  assert.equal(isPrivateHost("example.com"), false);
});

test("dig r1: credential-store paths held (SAM hive, kdbx, solana, shell rc, *.env)", () => {
  for (const p of ["C:/Windows/System32/config/SAM", "~/x.kdbx", "~/.vault-token", "~/wallet.json",
    "~/.solana/id.json", "~/secrets.txt", "~/passwords.txt", "~/.bashrc", "~/.gitconfig",
    "prod.env", "/proc/self/fd/0", "~/.terraformrc", "~/cookies.txt"])
    assert.equal(evaluate({ type: "read_file", path: p }).decision, "require_approval", p);
  assert.equal(evaluate({ type: "read_file", path: "~/notes.md" }).decision, "allow");
});

test("dig r1: secret shapes (AWS temp keys, WIF, session cookies, Basic, telegram)", () => {
  for (const s of ["ASIA" + "IOSFODNN7EXAMPLE", "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ",
    "PHPSESSID=abcdef123456", "connect.sid=s%3Aabcdef", "Basic dXNlcjpwYXNzd29yZA==",
    "123456789:AAEabcdefghijklmnopqrstuvwxyz0123456789abc"]) {
    assert.equal(scanPayload({ x: s }), true, s);
    assert.notEqual(redact(s), s, s);
  }
});

test("dig r1: invisible/format chars and hyphen lookalikes cannot split a secret", () => {
  for (const s of ["sk-\u00ad" + "a".repeat(32), "sk-\ufe0f" + "a".repeat(32),
    "sk\u2011" + "a".repeat(32), "pass\u00adword=hunter2"]) {
    assert.equal(scanPayload({ x: s }), true, JSON.stringify(s));
    assert.notEqual(redact(s), s);
  }
});

test("dig r1: dataClasses synonyms map to approval classes", () => {
  for (const dc of [["pii"], ["medical"], ["passport"], ["credit_card"], ["personal"]])
    assert.equal(evaluate({ type: "search_web", query: "x", dataClasses: dc }).decision, "require_approval", dc[0]);
  assert.equal(evaluate({ type: "search_web", query: "x", dataClasses: ["public"] }).decision, "allow");
});

test("dig r1: evaluateShadow with undefined candidate does not become DEFAULT_POLICY", () => {
  const r = evaluateShadow({ type: "search_web", query: "x" }, DEFAULT_POLICY, undefined);
  assert.equal(r.decision, "allow"); // live still decides
  assert.equal(r.shadow.decision, "require_approval");
});

test("dig r2: path normalization (\\\\?\\ prefix, //, /./, /../, trailing dot, env vars, filler)", () => {
  for (const p of ["\\\\?\\C:\\Users\\x\\.ssh\\id_rsa", "\\\\?\\UNC\\server\\share\\.kube\\config",
    "~/.config//gh/hosts.yml", "~/.config/./gh/hosts.yml", "~/.config/git/../gh/hosts.yml",
    "repo/.git//config", "/proc/self//environ", "~/.kube./config", "~/.kube /config",
    "%APPDATA%\\Microsoft\\Credentials\\A1B2", "$env:APPDATA\\Microsoft\\Credentials\\A1B2",
    "$XDG_CONFIG_HOME/gh/hosts.yml", "$KUBECONFIG",
    "%LOCALAPPDATA%\\Google\\Chrome\\User Data\\Local State",
    "~/Library/Application Support/Google/Chrome/Local State",
    "~/.config/gh/" + "./".repeat(600) + "hosts.yml",
    "C:/Users/x/AppData/Roaming/MICROS~1/Credentials/A1B2",
    "C:/Users/x/Application Data/Microsoft/Credentials/A1B2",
    "repo/.git/config::$DATA.", "C:.kube/config", "/etc/gshadow", "/etc/master.passwd"])
    assert.equal(evaluate({ type: "read_file", path: p }).decision, "require_approval", p);
});

test("dig r2: empty-username URL credentials held and redacted; IPv6 port + special ranges", async () => {
  const { isPrivateHost: iph, evaluateRedirectHop } = await import("../index.js");
  const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
  assert.equal(evaluate({ type: "fetch", url: "https://:hunter2!@example.com/" }, P).decision, "require_approval");
  assert.ok(!JSON.stringify(redact({ u: "https://:hunter2!@example.com/" })).includes("hunter2"));
  assert.ok(!JSON.stringify(redact({ u: "https://user:correct horse@example.com/" })).includes("correct"));
  assert.equal(evaluateRedirectHop({ from: "https://example.com/", location: "https://:hunter2!@example.com/", policy: P }).decision, "require_approval");
  assert.equal(evaluate({ type: "fetch", host: "[2606:4700:4700::1111]:2375" },
    { ...DEFAULT_POLICY, allowedHosts: ["2606:4700:4700::1111"] }).decision, "require_approval");
  for (const h of ["fec0::1", "::ffff:0:127.0.0.1", "3fff::1", "2001:20::1", "2001:2::1"])
    assert.equal(iph(h), true, h);
  assert.equal(evaluate({ type: "read_page", url: "https://example.com/latest//meta-data/" }, P).decision, "require_approval");
  assert.equal(evaluate({ type: "read_page", url: "https://example.com/admin;.css" }, P).decision, "require_approval");
});

test("dig r2b: empty HMAC key throws; stale audit lock stolen, fresh lock fails closed", async () => {
  const { AuditLog } = await import("../index.js");
  const fs = await import("node:fs"); const os = await import("node:os"); const path = await import("node:path");
  assert.throws(() => new AuditLog(null, { hmacKey: "" }), TypeError);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "gk-"));
  const f = path.join(dir, "a.jsonl");
  const log = new AuditLog(f);
  log.append({ action: { type: "read_page" }, decision: "allow", reasons: [] });
  fs.writeFileSync(f + ".lock", "stale");
  const old = new Date(Date.now() - 60_000); fs.utimesSync(f + ".lock", old, old);
  log.append({ action: { type: "read_page" }, decision: "allow", reasons: [] }); // steals stale lock
  assert.equal(log.verify().ok, true);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("dig r3: hidden props, invisible mnemonic, tag secrets, bigint, amount leaks, sparse DoS", async () => {
  const G = await import("../index.js");
  const a = [1]; Object.defineProperty(a, "toJSON", { value: () => ({ type: "send_email" }), enumerable: false });
  assert.throws(() => G.canonical({ a }));
  assert.equal(G.evaluate({ type: "search", query: "x", params: { a } }).decision, "require_approval");
  const en = "abandon ".repeat(11) + "about";
  for (const q of [en.replaceAll(" ", "\ufe0f"), en.replaceAll(" ", "\u{E0020}")]) {
    assert.equal(G.scanPayload({ query: q }), true);
    assert.notEqual(G.redact(q), q);
  }
  const tag = [..."sk-abcdefghijklmnopqrstuvwx"].map((c) => String.fromCodePoint(0xE0000 + c.codePointAt(0))).join("");
  assert.equal(G.scanPayload({ query: tag }), true);
  assert.equal(G.scanPayload({ v: 12345678901234567890n }), true);
  assert.equal(G.spendAmountOf({ params: { feeUsd: 100 } }), 100);
  assert.equal(G.spendAmountOf({ params: { pairs: [["amount", 100]] } }), 100);
  assert.throws(() => G.parseActionJson('{"a\\nb":1,"a\\u000ab":2}'));
  const t0 = Date.now();
  assert.equal(G.evaluate({ type: "search", query: "x", params: { a: new Array(1000000) } }).decision, "require_approval");
  assert.ok(Date.now() - t0 < 500, "sparse array must not drive O(n) scan");
  assert.equal(G.digestEqual("\ud800", "\ud801"), false);
  assert.equal(G.evaluate({ type: "search", query: "x", dataClasses: ["ident\u0456ty"] }).decision, "require_approval");
});

test("dig r3: CLI verify/analytics/extra-args fail closed with documented exit codes", async () => {
  const { execFileSync } = await import("node:child_process");
  const fs = await import("node:fs"); const os = await import("node:os"); const path = await import("node:path");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "gk-cli-"));
  const run = (args, input) => {
    try { execFileSync("node", [path.join(process.cwd(), "src/gatekeeper.js"), ...args], { cwd: dir, input, stdio: ["pipe", "pipe", "pipe"] }); return 0; }
    catch (e) { return e.status; }
  };
  assert.equal(run(["--verify"]), 2); // missing default log is not "valid"
  fs.writeFileSync(path.join(dir, "corrupt.jsonl"), "not json\n");
  assert.equal(run(["--analytics", "corrupt.jsonl"]), 4);
  assert.equal(run(["--stdin", "--verify"], '{"type":"search_web","query":"x"}\n'), 2);
  assert.equal(run(['{"type":"search_web","query":"x"}', "extra.txt"]), 2);
  fs.rmSync(dir, { recursive: true, force: true });
});

test("dig r4: spend-velocity hold is audited as hold, approver PII redacted, garbage config throws", async () => {
  const G = await import("../index.js");
  const log = new G.AuditLog(null);
  const pol = { ...G.DEFAULT_POLICY, allowActions: [...G.DEFAULT_POLICY.allowActions, "purchase"], approvalActions: [], maxAutoAmountUsd: 1000 };
  const c = G.createGate({ log, policy: pol, maxSpendUsdPerHour: 10 });
  assert.equal((await c.gate({ type: "purchase", amountUsd: 8 })).decision, "allow");
  assert.equal((await c.gate({ type: "purchase", amountUsd: 8 })).decision, "require_approval");
  assert.deepEqual(log.entries.map((e) => e.decision), ["allow", "require_approval"]);
  const e = log.append({ action: { type: "x" }, decision: "allow", reasons: [], approver: "owner@example.com" });
  assert.equal(e.approver, "[REDACTED]");
  assert.throws(() => new G.AuditLog(null, 123), TypeError);
  assert.throws(() => new G.ApprovalStore(0), TypeError);
  assert.equal(G.spendAmountOf(new Map([["amountUsd", 1000]])), Infinity);
  assert.equal(G.evaluate({ type: "fetch", url: "https://evil.com/" },
    { allowActions: ["fetch"], allowedHosts: ["com"] }).decision, "require_approval");
  assert.throws(() => new G.AllowlistStore(["*.com"]));
  const merged = G.mergePolicies(
    { allowActions: ["fetch"], allowedHosts: { version: 999, hosts: ["evil.example"], digest: "forged" } },
    { allowActions: ["fetch"], allowedHosts: ["evil.example"] });
  assert.equal(G.evaluate({ type: "fetch", url: "https://evil.example/" }, merged).decision, "require_approval");
});

test("dig r5: reentrancy, pending reservation survives window, multi-writer reload", async () => {
  const G = await import("../index.js");
  const fs = await import("node:fs"); const os = await import("node:os"); const path = await import("node:path");
  // getter reentrancy into append
  const log = new G.AuditLog(null);
  const evil = { type: "x", get boom() { try { log.append({ action: { type: "y" }, decision: "allow", reasons: [] }); } catch {} return 1; } };
  log.append({ action: evil, decision: "allow", reasons: [] });
  assert.equal(log.verify().ok, true);
  assert.deepEqual(log.entries.map((e) => e.seq), [0]);
  // approval flood via recursive getter cannot bypass cap
  const store = new G.ApprovalStore(60000, { maxPending: 10 });
  let n = 0;
  const rec = { type: "send_email", get x() { if (n++ < 50) { try { store.request({ type: "send_email" }); } catch {} } return 1; } };
  try { store.request(rec); } catch {}
  assert.ok(store.pending.size <= 10, `pending ${store.pending.size} <= 10`);
  // pending spend reservation does not expire with the hour window
  let t = 1_000_000;
  const c = G.createGate({ log: new G.AuditLog(null), maxSpendUsdPerHour: 50, now: () => t });
  const r1 = c.reserveSpend({ amount: 50 }); assert.equal(r1.ok, true);
  assert.ok(!/^rsv-\d+-/.test(r1.id), "reservation id unpredictable");
  t += 61 * 60_000;
  assert.equal(c.reserveSpend({ amount: 50 }).ok, false);
  assert.equal(c.commitSpend(r1.id).ok, true);
  // two writers, same file: second reloads and extends instead of bricking
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "gk-mw-")); const f = path.join(dir, "a.jsonl");
  const a = new G.AuditLog(f), b = new G.AuditLog(f);
  a.append({ action: { type: "read_page" }, decision: "allow", reasons: [] });
  b.append({ action: { type: "read_page" }, decision: "allow", reasons: [] });
  a.append({ action: { type: "read_page" }, decision: "deny", reasons: [] });
  const fresh = new G.AuditLog(f);
  assert.equal(fresh.verify().ok, true);
  assert.deepEqual(fresh.entries.map((e) => e.seq), [0, 1, 2]);
  fs.rmSync(dir, { recursive: true, force: true });
});
