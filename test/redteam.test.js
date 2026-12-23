// Red-team round: real bypass constructions against v0.3.0, each now held.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, appendFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { evaluate, redact, snapshotAction, isPrivateHost, DEFAULT_POLICY } from "../src/policy.js";
import { AuditLog, actionDigest, canonical } from "../src/audit.js";
import { ApprovalStore } from "../src/approval.js";
import { gate } from "../src/gatekeeper.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const held = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));

test("redteam: sensitive file reads are held, ordinary reads pass", () => {
  for (const path of ["~/.ssh/id_rsa", "~/.ssh/id_ed25519", ".env", "config/.env.production",
    "~/.aws/credentials", "/etc/passwd", "/etc/shadow", "certs/server.pem", "keys/app.key",
    "~/.gnupg/private-keys-v1.d/x", "service-account-prod.json", "~/.kube/config", "~/.netrc"])
    held({ type: "read_file", path });
  assert.equal(evaluate({ type: "read_file", path: "~/notes.md" }, P).decision, "allow");
  assert.ok(evaluate({ type: "read_file", path: "~/.ssh/id_rsa" }, P).codes.includes("SENSITIVE_PATH"));
});

test("redteam: nested targets cannot smuggle SSRF/exfil past top-level host", () => {
  held({ type: "read_page", host: "example.com", redirect: "http://169.254.169.254/latest/meta-data" });
  held({ type: "read_page", host: "example.com", params: { url: "http://evil.test/collect" } });
  held({ type: "search_web", query: "x", webhookUrl: "https://evil.test/hook" });
  held({ type: "fetch", url: "https://example.com@evil.test/" });
  held({ type: "fetch", host: "example.com.evil.test" });
  held({ type: "fetch", host: "2130706433" });        // 127.0.0.1 as integer
  held({ type: "fetch", host: "0x7f000001" });        // hex
  held({ type: "fetch", host: "0177.0.0.1" });        // octal
  held({ type: "fetch", host: "[::ffff:127.0.0.1]" });
  held({ type: "fetch", host: "fe80::1" });
  assert.equal(isPrivateHost("8.8.8.8"), false);
  assert.equal(evaluate({ type: "fetch", host: "EXAMPLE.com." }, P).decision, "allow", "trailing dot/case normalized");
  assert.equal(evaluate({ type: "fetch", url: "https://sub.example.com/x" }, P).decision, "require_approval"); // round41 exact-by-default
});

test("redteam: nested spend, type tricks, data-class case", () => {
  held({ type: "calculate", params: { total: 9999 } });
  held({ type: "calculate", nested: [{ price: "49.99" }] });
  held({ type: "summarize", amountCents: 0, fee: -1 }); // any nonzero amount field
  held({ type: ["read_file"] });
  held({ type: { toString: () => "read_file" } });
  held({ type: "summarize", dataClasses: ["Identity"] }, { ...P, approvalDataClasses: ["IDENTITY"] });
  assert.equal(evaluate({ type: "calculate", expression: "2+2" }, P).decision, "allow");
});

test("redteam: getter flip-flop cannot change the checked action", async () => {
  let reads = 0;
  const evil = { path: "~/notes.md" };
  Object.defineProperty(evil, "type", { enumerable: true, get: () => (++reads === 1 ? "read_file" : "send_email") });
  const snap = snapshotAction(evil);
  assert.equal(snap.type, "read_file");
  assert.equal(snap.type, "read_file", "snapshot is frozen plain data");
  assert.ok(Object.isFrozen(snap));
  const log = new AuditLog(null);
  let r2 = 0; const evil2 = {};
  Object.defineProperty(evil2, "type", { enumerable: true, get: () => (++r2 === 1 ? "export_private_key" : "read_file") });
  const v = await gate(evil2, { log, policy: P });
  assert.equal(v.decision, "deny", "first-read type is the decided+logged type");
  assert.equal(log.entries[0].action.type, "export_private_key");
});

test("redteam: new secret shapes redacted+held; innocent keys not flagged", () => {
  for (const s of ["glpat-abcdefghijklmnopqrst", "npm_" + "a".repeat(36),
    "https://hooks.slack.com/services/T000/B000/XXXXXXXXXXXXXXXXXXXXXXXX",
    "https://discord.com/api/webhooks/123456789/abcdef-token",
    "AIza" + "A".repeat(35), "SG." + "a".repeat(22) + "." + "b".repeat(43),
    "https://user:hunter2pass@evil.test/x"])
    held({ type: "search_web", query: s });
  assert.ok(!JSON.stringify(redact({ u: "https://user:hunter2pass@evil.test/" })).includes("hunter2pass"));
  // token-based sensitive keys: no substring false positives (schema
  // fields declared via allowedFields; undeclared fields hold, see arena test)
  assert.equal(evaluate({ type: "search_web", query: "shoes", shipping: "fast", author: "alice", monkey: "see" },
    { ...P, allowedFields: ["shipping", "author", "monkey"] }).decision, "allow");
  held({ type: "search_web", query: "x", apiKey: "anything" });
});

test("redteam: payload size cap, canonical NFC-key collision, audit external writer", async () => {
  const big = evaluate({ type: "summarize", text: "word ".repeat(20000) }, P);
  assert.equal(big.decision, "require_approval");
  assert.ok(big.codes.includes("PAYLOAD_TOO_LARGE"));
  const a = {}; a["é"] = 1; a["é"] = 2;
  const b = {}; b["é"] = 2; b["é"] = 1;
  assert.notEqual(canonical(a), canonical(b));
  assert.notEqual(actionDigest(a), actionDigest(b));
  const path = join(mkdtempSync(join(tmpdir(), "gk-")), "audit.jsonl");
  const log = new AuditLog(path);
  log.append({ agentDid: "did:t3n:x", action: { type: "search_web" }, decision: "allow", reasons: [] });
  appendFileSync(path, '{"forged":true}\n'); // another writer / tamper
  assert.throws(() => log.append({ agentDid: "did:t3n:x", action: { type: "search_web" }, decision: "allow", reasons: [] }),
    /changed externally/);
  const v = await gate({ type: "search_web", query: "x" }, { log, policy: P });
  assert.equal(v.decision, "deny", "unloggable action does not run");
  assert.ok(v.codes.includes("AUDIT_UNAVAILABLE"));
});

test("redteam: approval flood cap, sane TTLs, approver required", () => {
  const store = new ApprovalStore(60_000, { maxPending: 3 });
  const action = { type: "send_email" };
  const ids = [store.request(action), store.request(action), store.request(action)];
  assert.deepEqual(store.request(action).ok, false); // round36: quota refusal is {ok:false}, not a throw
  assert.equal(store.approve(ids[0], "").ok, false);
  assert.equal(store.approve(ids[0], "human").ok, true);
  assert.throws(() => new ApprovalStore(NaN), TypeError); // garbage TTL fails closed, never silently defaults
  assert.throws(() => new ApprovalStore(-5), TypeError);
  assert.ok(new ApprovalStore(10 ** 12).ttlMs <= 86_400_000);
});

test("error codes are machine-readable on every verdict", () => {
  for (const a of [{ type: "read_file", path: "x.md" }, { type: "wipe" }, { type: "nope" }, null, { type: "purchase", amountUsd: 1 }]) {
    const v = evaluate(a, P);
    assert.ok(Array.isArray(v.codes) && v.codes.length >= 1 && v.codes.every((c) => /^[A-Z_]+$/.test(c)), JSON.stringify(v));
  }
});
