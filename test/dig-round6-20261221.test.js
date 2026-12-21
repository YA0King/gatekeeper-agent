// Round 6 (2026-12-21): two hunter routes — 6B policy bypasses
// (mnemonic residual, content-field structured descendants, recovery
// codes, card-in-id, currency spend, nested type suffixes, private-IP
// spellings, path-exemption differentials, remaining false positives)
// and 6A runtime/CLI (pending expiry, HMAC env, CLI identity/flags,
// wall-clock, recordSpend clock, recover, small items).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync, existsSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import {
  evaluate, redact, scanPayload, containsMnemonic, createGate, AuditLog,
  ApprovalStore, DEFAULT_POLICY, spendAmountOf,
} from "../index.js";
import { BIP39_EN } from "../src/bip39-en.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"], maxAutoAmountUsd: 100 };
const allow = (a, p = P) => assert.equal(evaluate(a, p).decision, "allow", JSON.stringify(a) + " -> " + evaluate(a, p).codes);
const hold = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a) + " -> " + evaluate(a, p).codes);

test("r6-1 mnemonic redaction leaves no residual words (18/21/24)", () => {
  assert.equal(redact("abandon ".repeat(22) + "about better"), "[REDACTED]");
  const words = BIP39_EN.split(" ");
  const phrase = (n, seedByte) => { // fixed-entropy checksum-valid phrase
    const entBits = (n * 11 * 32) / 33, ent = Buffer.alloc(entBits / 8, seedByte);
    const cs = createHash("sha256").update(ent).digest()[0] >> (8 - entBits / 32);
    let bits = ""; for (const b of ent) bits += b.toString(2).padStart(8, "0");
    bits += cs.toString(2).padStart(entBits / 32, "0");
    return Array.from({ length: n }, (_, i) => words[parseInt(bits.slice(i * 11, i * 11 + 11), 2)]);
  };
  for (const n of [18, 21, 24]) for (const seed of [0, 7, 42, 200]) {
    const w = phrase(n, seed), out = redact(w.join(" "));
    assert.equal(containsMnemonic(w.join(" ")), true);
    assert.deepEqual(w.filter((x) => out.split(/\s+/).includes(x)), [], `${n} words seed ${seed}: ${out}`);
  }
  // Short-run window redaction keeps neighbouring prose.
  const out = redact("before " + "abandon ".repeat(11) + "about afterword");
  assert.ok(out.startsWith("before ") && out.endsWith(" afterword") && !out.includes("abandon"), out);
});

test("r6-2 content-field exemption covers prose strings only, not structured descendants", () => {
  hold({ type: "list", params: { content: { amountUsd: "5000", method: "POST", type: "purchase" } } });
  hold({ type: "list", note: { dataClasses: "financial" } });
  hold({ type: "list", note: { url: "javascript:alert(1)" } });
  hold({ type: "list", note: { resolvedIp: "169.254.169.254" } });
  hold({ type: "list", note: { followRedirects: "true" } });
  hold({ type: "list", text: [{ amountUsd: "5000" }] });
  allow({ type: "summarize", text: "see https://news.example.org/story for details" });
  allow({ type: "search_web", query: "how to configure a .env file in Node" });
});

test("r6-3 recovery-code shapes hold and redact; metadata stays allowed", () => {
  for (const [k, v] of [["backupCode", "12345678"], ["recoveryCode", "ABCD-1234-EFGH"],
      ["verificationCode", "A1B2C3"], ["backupCode", 12345678], ["backupCodes", "ABCD-1234"],
      ["recoveryKey", "ABCD-1234"], ["sessionId", "0123456789abcdef"],
      ["backup", "correct horse battery staple"]]) {
    hold({ type: "list", params: { [k]: v } });
    assert.equal(redact({ [k]: v })[k], "[REDACTED]", k);
  }
  allow({ type: "list", params: { backupEnabled: true, verificationStatus: "verified" } });
  assert.deepEqual(redact({ backupEnabled: true }), { backupEnabled: true });
});

test("r6-4 Luhn card under id key holds; snowflake passes; DAG verdict is order-independent", () => {
  hold({ type: "list", params: { id: 4111111111111111 } });
  assert.equal(redact({ id: 4111111111111111 }).id, "[REDACTED]");
  allow({ type: "list", params: { id: 1234567890123456789 } });
  const arr = [4111111111111111];
  hold({ type: "list", params: { id: arr, number: arr } });
  hold({ type: "list", params: { number: arr, id: arr } });
  assert.equal(scanPayload({ id: arr, number: arr }), scanPayload({ number: arr, id: arr }));
});

test("r6-5 value/maxAmount with currency count toward per-action spend", () => {
  hold({ type: "list", params: { value: 5000, currency: "USD" } });
  hold({ type: "list", params: { maxAmount: 5000, currency: "USD" } });
  hold({ type: "list", params: { amountMax: 5000, currency: "USD" } });
  hold({ type: "list", params: { priceCap: 5000, currency: "USD" } });
  allow({ type: "list", params: { value: 5 } });
  allow({ type: "list", params: { maxPrice: 5000 } });
  assert.equal(spendAmountOf({ params: { maxAmount: 5000, currency: "USD" } }), 5000);
  assert.equal(spendAmountOf({ params: { value: 5000, currency: "USD" } }), 5000);
});

test("r6-6 nested type verb roots, object-form type, recipient object", () => {
  for (const t of ["purchase_now", "send_email_now", "shell_exec_now", "transfer_money_now",
      "delete_all_files", "send_money", "wire_funds"])
    hold({ type: "list", params: { type: t } });
  hold({ type: "list", params: { type: { value: "purchase" } } });
  hold({ type: "list", params: { to: { name: "alice" } } });
  allow({ type: "list", params: { type: "document" } });
  allow({ type: "list", params: { type: "email" } });
  allow({ type: "list", params: { to: "alice" } }); // bare list filter: documented boundary
});

test("r6-7 private-IP URL spellings hold in prose and structured fields", () => {
  for (const q of ["http:/169.254.169.254/latest", "http:169.254.169.254",
      "http:\\\\169.254.169.254\\latest", "see //169.254.169.254/x here",
      "see http:/169.254.169.254/x here", "see http:169.254.169.254 here"])
    hold({ type: "search_web", query: q });
  hold({ type: "list", params: { redirect: "http:/10.0.0.1/admin" } });
  allow({ type: "search_web", query: "what is version 1.2.3.4 of the spec" });
});

test("r6-8 path-exemption separator differentials hold; true placeholders pass", () => {
  for (const path of [".env;.example", ".env%00.example", ".env:.example", "id_rsa;.pub"])
    hold({ type: "read_file", path });
  allow({ type: "read_file", path: ".env.example" });
  allow({ type: "read_file", path: "id_rsa.pub" });
});

test("r6-9 remaining false positives pass; real secrets still hold", () => {
  allow({ type: "list", params: { code: "python" } });
  allow({ type: "list", params: { code: "javascript" } });
  allow({ type: "summarize", text: "Password: must be at least 12 characters" });
  allow({ type: "summarize", text: "Secret: ingredient is love" });
  allow({ type: "summarize", text: "Token: economy explained" });
  hold({ type: "summarize", text: "Password: hunter2x9!" });
  allow({ type: "list", params: { tags: ["password", "security"] } });
  allow({ type: "list", params: { category: "secret" } });
  allow({ type: "list", params: { seed: "correct horse battery staple extra" } });
  allow({ type: "read_page", host: "example.com", path: "/docs/api-keys" });
  allow({ type: "read_page", host: "example.com", path: "/blog/cookies.txt" });
  allow({ type: "read_file", path: "passwords.md" });
  hold({ type: "read_file", path: ".env" });
  allow({ type: "list", params: { accountId: "12345678" } });
  hold({ type: "list", params: { accountNumber: "12345678" } });
  hold({ type: "list", params: { sessionId: "123e4567-e89b-12d3-a456-426614174000" } }); // UUID session stays held (boundary)
});

test("r6-10 pending spend reservation expires after max approval TTL, never inside it", () => {
  let now = 1_000_000;
  const g = createGate({ log: new AuditLog(null), maxSpendUsdPerHour: 100, now: () => now });
  const r = g.reserveSpend({ type: "purchase", amountUsd: 60 });
  assert.equal(r.ok, true);
  now += 24 * 3_600_000; // 24h later: approval could still be live, budget still pinned
  assert.equal(g.stats().pendingSpendUsd, 60);
  assert.equal(g.reserveSpend({ type: "purchase", amountUsd: 60 }).ok, false);
  now += 11 * 60_000; // past 24h10m: abandoned reservation released
  assert.equal(g.stats().pendingSpendUsd, 0);
  assert.equal(g.stats().pendingSpendLastHourUsd, 0); // legacy alias agrees
  assert.equal(g.commitSpend(r.id).ok, false); // expired reservation cannot commit
  assert.equal(g.reserveSpend({ type: "purchase", amountUsd: 60 }).ok, true);
});

test("r6-11 empty/whitespace HMAC key throws (env and explicit); explicit undefined opts out", () => {
  const saved = process.env.GATEKEEPER_AUDIT_HMAC_KEY;
  try {
    process.env.GATEKEEPER_AUDIT_HMAC_KEY = "";
    assert.throws(() => new AuditLog(null), /GATEKEEPER_AUDIT_HMAC_KEY/);
    process.env.GATEKEEPER_AUDIT_HMAC_KEY = "   ";
    assert.throws(() => new AuditLog(null), /GATEKEEPER_AUDIT_HMAC_KEY/);
    assert.equal(new AuditLog(null, { hmacKey: undefined }).hmacKey, null); // example opt-out path
    delete process.env.GATEKEEPER_AUDIT_HMAC_KEY;
    assert.throws(() => new AuditLog(null, { hmacKey: "   " }), /hmacKey/);
    assert.throws(() => new AuditLog(null, { hmacKey: "" }), /hmacKey/);
  } finally {
    if (saved === undefined) delete process.env.GATEKEEPER_AUDIT_HMAC_KEY;
    else process.env.GATEKEEPER_AUDIT_HMAC_KEY = saved;
  }
});

const cli = (args, opts = {}) => {
  const dir = mkdtempSync(join(tmpdir(), "gk-r6-"));
  return spawnSync(process.execPath, ["src/gatekeeper.js", ...args], {
    cwd: new URL("..", import.meta.url).pathname, encoding: "utf8",
    env: { ...process.env, GATEKEEPER_AUDIT: join(dir, "audit.jsonl"),
      T3N_API_KEY: "", AGENT_DID: "", ...opts.env },
    input: opts.input,
  });
};

test("r6-12 CLI flags: help extras, duplicate flags, -- separator, empty GATEKEEPER_AUDIT, BOM stdin", () => {
  assert.equal(cli(["--help"]).status, 0);
  assert.equal(cli(["--help", "extra"]).status, 2);
  assert.equal(cli(["--json", "--json", '{"type":"list"}']).status, 2);
  const sep = cli(["--json", "--", '{"type":"search_web","query":"hackathons"}']);
  assert.equal(sep.status, 0, sep.stderr);
  assert.equal(JSON.parse(sep.stdout.trim()).decision, "allow");
  assert.equal(cli(['{"type":"list"}'], { env: { GATEKEEPER_AUDIT: "" } }).status, 2);
  const bom = cli(["--stdin", "--json"], { input: "\uFEFF{\"type\":\"search_web\",\"query\":\"hackathons\"}\n" });
  assert.equal(bom.status, 0, bom.stderr);
  assert.equal(JSON.parse(bom.stdout.trim()).decision, "allow");
});

test("r6-13 CLI identity: offline/auth-failed/self-reported are explicit in JSON, exit stays verdict code", () => {
  const off = cli(["--json", '{"type":"search_web","query":"hackathons"}']);
  const offJ = JSON.parse(off.stdout.trim());
  assert.equal(off.status, 0);
  assert.equal(offJ.identity, "offline"); assert.equal(offJ.authenticated, false);
  // Configured but unprovable key: explicit stderr + unauthenticated JSON.
  const bad = cli(["--json", '{"type":"search_web","query":"hackathons"}'],
    { env: { T3N_API_KEY: "not-a-key" } });
  assert.equal(bad.status, 0); // verdict code preserved for pipelines
  assert.match(bad.stderr, /authentication FAILED/);
  assert.equal(JSON.parse(bad.stdout.trim()).authenticated, false);
  // AGENT_DID: oversized/garbage ignored; plausible DID labelled self-reported.
  const huge = cli(["--json", '{"type":"search_web","query":"hackathons"}'],
    { env: { AGENT_DID: "did:t3n:" + "a".repeat(5000) } });
  assert.equal(JSON.parse(huge.stdout.trim()).agentDid, null);
  assert.match(huge.stderr, /AGENT_DID/);
  const self = cli(["--json", '{"type":"search_web","query":"hackathons"}'],
    { env: { AGENT_DID: "did:t3n:0123456789abcdef0123456789abcdef01234567" } });
  const selfJ = JSON.parse(self.stdout.trim());
  assert.equal(selfJ.identitySource, "self-reported");
  assert.equal(selfJ.authenticated, false);
});

test("r6-14 CLI --recover backs up and truncates only the incomplete tail", () => {
  const dir = mkdtempSync(join(tmpdir(), "gk-r6-rec-"));
  const file = join(dir, "audit.jsonl");
  const log = new AuditLog(file);
  log.append({ agentDid: null, action: { type: "list" }, decision: "allow", reasons: [] });
  writeFileSync(file, readFileSync(file, "utf8") + '{"seq":1,"partial"'); // crash mid-append
  const r = spawnSync(process.execPath, ["src/gatekeeper.js", "--recover", file],
    { cwd: new URL("..", import.meta.url).pathname, encoding: "utf8",
      env: { ...process.env, T3N_API_KEY: "", AGENT_DID: "" } });
  assert.equal(r.status, 0, r.stderr);
  const j = JSON.parse(r.stdout);
  assert.equal(j.ok, true); assert.ok(existsSync(j.backup));
  assert.ok(readdirSync(dir).some((f) => f.includes(".bak-")));
  assert.equal(new AuditLog(file).verify().ok, true);
  // Nothing to recover on a healthy log: refused, exit 4.
  const again = spawnSync(process.execPath, ["src/gatekeeper.js", "--recover", file],
    { cwd: new URL("..", import.meta.url).pathname, encoding: "utf8",
      env: { ...process.env, T3N_API_KEY: "", AGENT_DID: "" } });
  assert.equal(again.status, 4);
});

test("r6-15 clock skew keeps approval token; recordSpend reads clock once; fractional config throws", () => {
  let now = 1_000_000;
  const store = new ApprovalStore(60_000, { now: () => now, clockSkewMs: 0 });
  const action = { type: "purchase", amountUsd: 5 };
  const id = store.request(action, " did:t3n:agent ");
  assert.equal(store.approve(id, "owner@example.com").ok, true);
  now -= 3_600_000; // wall clock rolled back an hour
  const early = store.reserve(id, action, "did:t3n:agent");
  assert.equal(early.ok, false); assert.equal(early.retryable, true);
  assert.match(early.why, /clock skew/);
  now += 3_600_000; // clock corrected: token still alive and spendable
  assert.equal(store.reserve(id, action, "did:t3n:agent").ok, true);
  // recordSpend: second clock read returning NaN must not poison totals.
  let reads = 0;
  const g = createGate({ log: new AuditLog(null), maxSpendUsdPerHour: 100,
    now: () => (++reads === 1 ? 5_000_000 : NaN) });
  const rec = g.recordSpend({ type: "purchase", amountUsd: 10 });
  assert.equal(rec.ok, true); assert.equal(rec.spendLastHourUsd, 10);
  // Fractional count/duration config throws; documented caps clamp.
  assert.throws(() => createGate({ log: new AuditLog(null), maxActionsPerMinute: 0.5 }), /integer/);
  assert.throws(() => new ApprovalStore(1000.5), /integer/);
  assert.throws(() => new ApprovalStore({ maxPending: 1.5 }), /integer/);
  assert.ok(new ApprovalStore(10 ** 12).ttlMs <= 86_400_000); // cap, documented
});
