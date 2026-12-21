// Round 5 (2026-12-21): false-positive + performance hunt regressions.
// Normal traffic must allow; real secrets/spend/paths must still hold.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  evaluate, redact, scanPayload, containsMnemonic, createGate, AuditLog,
  ApprovalStore, DEFAULT_POLICY, spendAmountOf,
} from "../index.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com", "github.com", "en.wikipedia.org", "2606:4700:4700::1111"] };
const allow = (a, p = P) => assert.equal(evaluate(a, p).decision, "allow", JSON.stringify(a) + " -> " + evaluate(a, p).codes);
const hold = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow", (() => { try { return JSON.stringify(a); } catch { return "circular"; } })());

test("r5-1 amount-key substrings: counts/ranges/caps/value/free are not spend", () => {
  allow({ type: "list", params: { limit: 20, totalCount: 1234, totalPages: 9 } });
  allow({ type: "read_page", host: "example.com", url: "https://example.com/?maxPrice=50&minPrice=5" });
  allow({ type: "calculate", params: { value: 5 } });
  allow({ type: "calculate", params: { cost: "free" } });
  allow({ type: "search_web", query: "shoes", params: { priceRange: [0, 50] } });
  hold({ type: "list", params: { amountUsd: 50 } });
  hold({ type: "purchase", amountUsd: "garbage" }); // approval action holds regardless
  hold({ type: "calculate", params: { amountUsd: "$garbage" } });
  assert.equal(spendAmountOf({ params: { value: 9 } }), 9); // velocity accounting still counts value
});

test("r5-2 broad sensitive tokens need secret-shaped values", () => {
  const meta = { sessionId: "abc123", accountId: 42, private: true, cardType: "visa", verificationStatus: "verified", backupEnabled: true };
  allow({ type: "list", params: meta });
  assert.deepEqual(redact({ params: meta }), { params: meta });
  allow({ type: "summarize", text: "Key: revenue grew 5 percent" });
  allow({ type: "summarize", text: "Account: active\nSession: started\nBackup: enabled\nSignature: John\nSeed: planted\nPin: on map\nCard: visa\nPrivate: true" });
  hold({ type: "list", params: { sessionId: "a1b2c3d4e5f6a7b8c9d0e1f2a3b4" } });
  hold({ type: "summarize", text: "card 4111 1111 1111 1111" });
  hold({ type: "list", params: { password: "hunter2secret" } });
  assert.equal(redact({ pin: "1234" }).pin, "[REDACTED]");
});

test("r5-3 big numbers: timestamps/snowflake ids pass, card numbers hold", () => {
  allow({ type: "list", params: { timestamp: 1766000000000, id: 1234567890123456789 } });
  assert.equal(redact({ timestamp: 1766000000000 }).timestamp, 1766000000000);
  assert.equal(scanPayload({ id: 1234567890123456789 }), false);
  hold({ type: "list", params: { cardNumber: 4111111111111111 } });
  assert.equal(redact({ cardNumber: 4111111111111111 }).cardNumber, "[REDACTED]");
  assert.equal(scanPayload({ number: 4111111111111111 }), true);
});

test("r5-4 content fields are not network targets/paths, secrets still scanned", () => {
  allow({ type: "summarize", text: "see https://news.example.org/story for details" });
  allow({ type: "translate", text: "see https://news.example.org/story", language: "zh" });
  allow({ type: "search_web", query: "how to configure a .env file in Node" });
  hold({ type: "summarize", text: "token: abcdef123456789" });
  hold({ type: "search_web", query: "http://169.254.169.254/latest" }); // whole field is a private URL
  hold({ type: "list", params: { url: "https://evil.example.org/x" } }); // structured params still checked
});

test("r5-5 nested generic fields need action/recipient/command shape", () => {
  allow({ type: "list", params: { type: "document" } });
  allow({ type: "translate", text: "hello", params: { from: "en", to: "zh" } });
  allow({ type: "list", params: { from: "2026-01-01", to: "2026-12-31" } });
  allow({ type: "list", params: { code: "US" } });
  allow({ type: "list", params: { approved: false } });
  hold({ type: "list", params: { type: "purchase", amountUsd: 5 } });
  hold({ type: "list", params: { approved: true } });
  hold({ type: "list", params: { code: "rm -rf /" } });
  hold({ type: "read_file", path: "notes.md", to: "alice" }); // top-level recipient still holds
});

test("r5-6 path exemptions: templates/public keys/docs, admin plane still holds", () => {
  allow({ type: "read_file", path: ".env.example" });
  allow({ type: "read_file", path: "~/.ssh/id_rsa.pub" });
  allow({ type: "read_file", path: "docs/secrets.md" });
  allow({ type: "read_file", path: "docs/api-keys.md" });
  allow({ type: "read_page", host: "example.com", url: "https://example.com/console/getting-started" });
  allow({ type: "read_page", host: "example.com", url: "https://example.com/management/guide" });
  hold({ type: "read_file", path: "docs/../.env" });
  hold({ type: "read_file", path: ".envrc" }); // kept sensitive: commonly holds real secrets
  hold({ type: "read_file", path: "recipes/cookies.txt" }); // kept sensitive: no directory-context exemption
  hold({ type: "read_page", host: "example.com", url: "https://example.com/console/admin" });
  hold({ type: "read_page", host: "example.com", url: "https://example.com/management/users" });
});

test("r5-7 IPv6 URL without port is not INVALID_URL", () => {
  allow({ type: "fetch", url: "https://[2606:4700:4700::1111]/dns" });
  allow({ type: "fetch", url: "https://[2606:4700:4700::1111]:443/dns" });
  hold({ type: "fetch", url: "https://[2606:4700:4700::1111]:2375/dns" });
});

test("r5-8 repeated-word runs are not mnemonics; window-only redaction", () => {
  assert.equal(containsMnemonic("word ".repeat(12)), false);
  assert.equal(containsMnemonic("tree ".repeat(12)), false);
  assert.equal(containsMnemonic("day ".repeat(24)), false);
  allow({ type: "summarize", text: "word ".repeat(12) });
  const phrase = "abandon ".repeat(11) + "about"; // checksum-valid BIP39 test vector
  const text = "before " + phrase + " afterword";
  const out = redact(text);
  assert.ok(out.startsWith("before ") && out.endsWith(" afterword") && !out.includes("abandon"), out);
});

test("r5-9 DAG shared references are not cycles", () => {
  const shared = { limit: 20 };
  allow({ type: "list", params: { filter: shared, sort: shared } });
  assert.deepEqual(redact({ params: { filter: shared, sort: shared } }),
    { params: { filter: { limit: 20 }, sort: { limit: 20 } } });
  const cyc = { type: "list", params: {} }; cyc.params.self = cyc.params;
  hold(cyc);
});

test("r5-P1/P5 allowlist cache correctness + reasons aggregation", () => {
  const hosts = Array.from({ length: 10000 }, (_, i) => "h" + i + ".example.com");
  const pol = { ...DEFAULT_POLICY, allowedHosts: hosts };
  allow({ type: "read_page", host: "h9999.example.com" }, pol);
  allow({ type: "calculate", params: {} }, pol); // no-host action skips allowlist work
  hosts[0] = "evil.example.com"; // mutation must be detected, not served stale
  allow({ type: "read_page", host: "evil.example.com" }, pol);
  hold({ type: "read_page", host: "h0.example.com" }, pol);
  const v = evaluate({ type: "list", params: Array.from({ length: 900 }, () => ({ path: ".env" })) }, P);
  assert.ok(v.reasons.length <= 12, "reasons aggregated: " + v.reasons.length);
  assert.ok(v.reasons.some((r) => r.includes("truncated")));
});

test("r5-P2/P3/P4 budgets: key-dense, DAG snapshot, oversized scan hold fast", () => {
  const dense = { type: "list", params: Array.from({ length: 4000 }, () =>
    Object.fromEntries(Array.from({ length: 10 }, (_, i) => ["k" + i, i]))) };
  assert.ok(evaluate(dense, P).codes.includes("NESTED_TOO_DEEP"));
  const shared = Object.fromEntries(Array.from({ length: 1000 }, (_, i) => ["k" + i, i]));
  hold({ type: "list", params: Array.from({ length: 9000 }, () => shared) });
  assert.equal(scanPayload({ a: Array.from({ length: 10 }, () => "z".repeat(100000)) }), true);
  hold({ type: "summarize", text: "x".repeat(100000), params: Array.from({ length: 9 }, () => ({ t: "y".repeat(100000) })) });
});

test("r5-P6/P7/M3 spend totals, per-agent quota, opportunistic expiry", async () => {
  let t = 1_000_000;
  const g = createGate({ log: new AuditLog(null), policy: { ...P, maxAutoAmountUsd: 1000 },
    maxActionsPerMinute: 100000, maxSpendUsdPerHour: 100, now: () => t });
  const r = g.reserveSpend({ type: "purchase", amountUsd: 60 });
  assert.equal(r.ok, true);
  assert.equal(g.reserveSpend({ type: "purchase", amountUsd: 60 }).ok, false); // pending counts
  assert.equal(g.commitSpend(r.id).ok, true);
  assert.equal(g.stats().spendLastHourUsd, 60);
  assert.equal(g.recordSpend({ type: "purchase", amountUsd: 50 }).overCap, true);
  t += 3_600_001; // window passes: totals prune
  assert.equal(g.stats().spendLastHourUsd, 0);
  const r2 = g.reserveSpend({ type: "purchase", amountUsd: 10 });
  assert.equal(g.releaseSpend(r2.id).ok, true);
  assert.equal(g.stats().pendingSpendLastHourUsd, 0);

  let now = 5000;
  const st = new ApprovalStore(1000, { now: () => now, clockSkewMs: 0, maxPending: 100 });
  const id = st.request({ type: "purchase" }, "did:x:a");
  assert.equal(st.size, 1);
  now += 2000;
  assert.equal(st.size, 0); // read-time expiry cleanup
  assert.equal(st.pendingCount(), 0);
  const id2 = st.request({ type: "purchase" }, "did:x:a"); // quota freed after expiry
  st.approve(id2, "human");
  const res = st.reserve(id2, { type: "purchase" }, "did:x:a");
  assert.equal(res.ok, true);
  assert.equal(st.commit(res.reservationId).ok, true);
  assert.equal(st.size, 0);
});

test("r5-M1 analytics verify cache invalidates on external file change", () => {
  const dir = mkdtempSync(join(tmpdir(), "gk-r5-"));
  const path = join(dir, "audit.jsonl");
  const log = new AuditLog(path);
  log.append({ action: { type: "calculate" }, decision: "allow", reasons: [] });
  assert.equal(log.analytics().chainValid, true);
  assert.equal(log.analytics().chainValid, true); // cached path
  const raw = readFileSync(path, "utf8").replace('"allow"', '"deny"');
  writeFileSync(path, raw); // external tamper: size/mtime change -> re-verify
  assert.equal(log.analytics().chainValid, false);
  assert.ok(new AuditLog(path).corrupt); // fresh load sees the tampered chain
});
