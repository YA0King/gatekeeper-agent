// Round-3 hardening: clock tolerance, two-phase consumption, external
// anchoring, shadow mode, redaction regression corpus, seeded property
// tests and chaos inputs. Deterministic: fixed-seed RNG, injected clocks.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { evaluate, evaluateShadow, redact, scanPayload, DEFAULT_POLICY } from "../src/policy.js";
import { AuditLog, actionDigest, canonical, fileAnchorSink, readAnchors } from "../src/audit.js";
import { ApprovalStore } from "../src/approval.js";
import { gate } from "../src/gatekeeper.js";

const tmp = () => join(mkdtempSync(join(tmpdir(), "gk-")), "audit.jsonl");

// --- clock tolerance ---------------------------------------------------
test("clock skew: token usable inside tolerance window, dead outside", () => {
  let t = 1_000_000;
  const store = new ApprovalStore(60_000, { clockSkewMs: 30_000, now: () => t });
  const action = { type: "send_email", to: "a@example.com" };
  const id = store.request(action);
  t += 60_000 + 20_000; // past expiry, inside skew (slow node clock)
  assert.equal(store.approve(id, "human").ok, true);
  assert.equal(store.consume(id, action).ok, true);
  const id2 = store.request(action); store.approve(id2, "human");
  t += 60_000 + 31_000; // beyond expiry + skew
  assert.equal(store.consume(id2, action).ok, false);
  // skew is capped: asking for a day of tolerance gets 5 minutes
  const capped = new ApprovalStore(1000, { clockSkewMs: 86_400_000, now: () => t });
  assert.equal(capped.clockSkewMs, 300_000);
});

// --- two-phase consumption ---------------------------------------------
test("two-phase: reserve/commit, rollback reissues, lapse burns", () => {
  let t = 5_000_000;
  const store = new ApprovalStore(300_000, { reserveTtlMs: 10_000, clockSkewMs: 0, now: () => t });
  const action = { type: "purchase", amountUsd: 5 };
  const id = store.request(action); store.approve(id, "human");
  const r1 = store.reserve(id, action);
  assert.equal(r1.ok, true);
  assert.equal(store.reserve(id, action).ok, false, "second reserve must lose");
  // definite failure -> rollback returns a fresh id, old id stays dead
  const back = store.rollback(r1.reservationId);
  assert.equal(back.ok, true); assert.notEqual(back.id, id);
  assert.equal(store.consume(id, action).ok, false);
  const r2 = store.reserve(back.id, action);
  assert.equal(store.commit(r2.reservationId).ok, true);
  assert.equal(store.commit(r2.reservationId).ok, false, "commit is single-use");
  // lapsed reservation burns the token (ambiguous outcome)
  const id3 = store.request(action); store.approve(id3, "human");
  const r3 = store.reserve(id3, action);
  t += 20_000;
  assert.equal(store.rollback(r3.reservationId).ok, false);
  assert.equal(store.consume(id3, action).ok, false);
  // wrong action at reserve burns, same as consume
  const id4 = store.request(action); store.approve(id4, "human");
  assert.equal(store.reserve(id4, { type: "purchase", amountUsd: 500 }).ok, false);
  assert.equal(store.reserve(id4, action).ok, false);
});

// --- external anchoring --------------------------------------------------
test("anchor: growth ok, truncation and rewrite across anchor detected", async () => {
  const log = new AuditLog(null, { hmacKey: "anchor-test-key" });
  log.append({ agentDid: "did:t3n:x", action: { type: "search_web" }, decision: "allow", reasons: [] });
  log.append({ agentDid: "did:t3n:x", action: { type: "send_email" }, decision: "require_approval", reasons: [] });
  const seen = [];
  const cp = await log.anchor(async (c) => seen.push(c));
  assert.equal(seen[0].head, cp.head);
  log.append({ agentDid: "did:t3n:x", action: { type: "search_web" }, decision: "allow", reasons: [] });
  assert.equal(log.verifyAgainstAnchor(cp).ok, true, "growth past anchor is fine");
  const truncated = new AuditLog(null, { hmacKey: "anchor-test-key" });
  truncated.entries = log.entries.slice(0, 1); truncated.lastHash = truncated.entries[0].hash;
  assert.equal(truncated.verifyAgainstAnchor(cp).ok, false, "shrink below anchor detected");
  const rewritten = new AuditLog(null, { hmacKey: "anchor-test-key" });
  rewritten.append({ agentDid: "did:t3n:x", action: { type: "search_web", q: "forged" }, decision: "allow", reasons: [] });
  rewritten.append({ agentDid: "did:t3n:x", action: { type: "send_email" }, decision: "require_approval", reasons: [] });
  assert.equal(rewritten.verifyAgainstAnchor(cp).ok, false, "rewritten prefix detected");
  assert.equal(log.verifyAgainstAnchor({ ...cp, headMac: "0".repeat(64) }).ok, false, "forged anchor rejected");
  assert.equal(new AuditLog(null).verifyAgainstAnchor(cp).ok, false, "keyed anchor, no key: fail-closed");
  // file sink round-trip
  const path = tmp() + ".anchors";
  await log.anchor(fileAnchorSink(path));
  const anchors = readAnchors(path);
  assert.equal(anchors.length, 1);
  assert.equal(log.verifyAgainstAnchor(anchors[0]).ok, true);
});

// --- shadow mode ---------------------------------------------------------
test("shadow: live decides, candidate diff flagged, loosening alarmed", async () => {
  const candidate = { ...DEFAULT_POLICY, allowActions: [...DEFAULT_POLICY.allowActions, "send_email"],
    approvalActions: DEFAULT_POLICY.approvalActions.filter((a) => a !== "send_email") };
  const r = evaluateShadow({ type: "send_email", to: "x@example.com" }, DEFAULT_POLICY, candidate);
  // payload scan still holds it even in candidate; use a clean action instead
  const r2 = evaluateShadow({ type: "summarize" }, { ...DEFAULT_POLICY, allowActions: [] }, DEFAULT_POLICY);
  assert.equal(r2.decision, "require_approval");
  assert.equal(r2.shadow.decision, "allow");
  assert.equal(r2.wouldChange, true); assert.equal(r2.wouldLoosen, true);
  assert.equal(r.decision, "require_approval", "live policy still decides");
  const log = new AuditLog(null);
  const v = await gate({ type: "summarize" }, { log, policy: { ...DEFAULT_POLICY, allowActions: [] }, shadowPolicy: DEFAULT_POLICY });
  assert.equal(v.decision, "require_approval");
  assert.equal(v.shadow.wouldLoosen, true);
  assert.equal(log.verify().ok, true);
});

// --- redaction regression corpus -----------------------------------------
// Every sample is a shape that leaked somewhere historically; none may
// survive redact(), and scanPayload must flag each as sensitive.
const CORPUS = [
  "sk-1234567890abcdefghijklmnopqrstuv",
  "Authorization: Bearer abcdef1234567890XYZ",
  "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart",
  "AKIAIOSFODNN7EXAMPLE",
  "ghp_1234567890abcdefghijklmnopqrstuvwx",
  "xoxb-1234567890-abcdefghijkl",
  "-----BEGIN PRIVATE KEY-----\nMIIBVAIBADANBg==\n-----END PRIVATE KEY-----",
  '{"password":"hunter2secret"}',
  "api_key=supersecretvalue123",
  "token: abcdef123456789",
  "contact alice.smith@example.co.uk please",
  "card 4111 1111 1111 1111 exp",
  "ssn 123-45-6789",
  "iban GB29NWBK60161331926819",
  "call +86 138 0013 8000 now",
  "0x" + "ab".repeat(32),
];
test("redaction corpus: no sample survives, all flagged", () => {
  for (const sample of CORPUS) {
    const out = JSON.stringify(redact({ note: sample }));
    const core = sample.replace(/[^A-Za-z0-9]/g, "").slice(4, 20);
    assert.ok(!out.replace(/[^A-Za-z0-9]/g, "").includes(core), `leaked: ${sample.slice(0, 32)}`);
    assert.equal(scanPayload({ note: sample }), true, `not flagged: ${sample.slice(0, 32)}`);
    assert.equal(redact(redact(sample)), redact(sample), "redact must be idempotent");
  }
});

// --- seeded property tests ------------------------------------------------
function rng(seed) { let s = seed >>> 0; return () => ((s = (s * 1664525 + 1013904223) >>> 0) / 2 ** 32); }
test("property: random actions never allow outside clean allowlist", () => {
  const rand = rng(20261221);
  const types = ["read_file", "search_web", "send_email", "purchase", "wipe", "unknown_thing", "fetch", "shell_exec", "", "READ-FILE", "send email"];
  for (let i = 0; i < 2000; i++) {
    const action = { type: types[Math.floor(rand() * types.length)] };
    if (rand() < 0.4) action.amountUsd = [0, -5, 9.99, "10", NaN, Infinity][Math.floor(rand() * 6)];
    if (rand() < 0.3) action.host = ["example.com", "169.254.169.254", "localhost", "evil.test"][Math.floor(rand() * 4)];
    if (rand() < 0.3) action.personalData = rand() < 0.5;
    if (rand() < 0.2) action.note = CORPUS[Math.floor(rand() * CORPUS.length)];
    if (rand() < 0.2) action.irreversible = true;
    const v = evaluate(action, DEFAULT_POLICY);
    assert.ok(["allow", "require_approval", "deny"].includes(v.decision));
    if (v.decision === "allow") {
      assert.ok(["read_file", "search_web"].includes(action.type.toLowerCase().replace(/[\s-]+/g, "_")), `allowed ${JSON.stringify(action)}`);
      assert.ok(!action.host && !action.personalData && !action.irreversible && !action.note);
      assert.ok(!(Number(action.amountUsd) > 0));
    }
  }
});
test("property: digest key-order invariant, value-sensitive", () => {
  const rand = rng(42);
  for (let i = 0; i < 500; i++) {
    const a = { type: "purchase", amountUsd: Math.floor(rand() * 1000), to: "x" + Math.floor(rand() * 100), nested: { b: rand(), a: [1, 2, 3] } };
    const shuffled = { nested: { a: [1, 2, 3], b: a.nested.b }, to: a.to, amountUsd: a.amountUsd, type: a.type };
    assert.equal(actionDigest(a), actionDigest(shuffled));
    assert.notEqual(actionDigest(a), actionDigest({ ...a, amountUsd: a.amountUsd + 1 }));
    assert.notEqual(actionDigest(a), actionDigest({ ...a, to: a.to + "!" }));
  }
  assert.equal(canonical({ x: -0 }), canonical({ x: 0 }));
  assert.notEqual(canonical({ x: undefined }), canonical({}));
});

// --- chaos ----------------------------------------------------------------
test("chaos: corrupt lines, deep/huge/circular payloads, throwing getters", async () => {
  const path = tmp();
  const log = new AuditLog(path);
  log.append({ agentDid: "did:t3n:x", action: { type: "search_web" }, decision: "allow", reasons: [] });
  writeFileSync(path, readFileSync(path, "utf8") + "{not json\n");
  const reloaded = new AuditLog(path);
  assert.equal(reloaded.verify().ok, false, "corrupt line must fail verify, not crash");
  let deep = { type: "read_file" }; let cur = deep;
  for (let i = 0; i < 60; i++) { cur.next = {}; cur = cur.next; }
  assert.ok(["allow", "require_approval", "deny"].includes(evaluate(deep).decision));
  assert.doesNotThrow(() => redact(deep));
  const circular = { type: "read_file" }; circular.self = circular;
  assert.doesNotThrow(() => evaluate(circular));
  assert.equal(scanPayload(circular) === true || scanPayload(circular) === false, true);
  const evil = { type: "read_file" };
  Object.defineProperty(evil, "apiKey", { enumerable: true, get() { throw new Error("boom sk-1234567890abcdefghij"); } });
  const v = evaluate(evil);
  assert.ok(!JSON.stringify(v).includes("sk-1234"), "getter error must not leak");
  assert.doesNotThrow(() => redact(evil));
  const huge = { type: "search_web", query: "x".repeat(200_000) };
  assert.ok(["allow", "require_approval"].includes(evaluate(huge).decision));
  // concurrent reserves: exactly one winner
  const store = new ApprovalStore();
  const action = { type: "send_email", to: "a@example.com" };
  const id = store.request(action); store.approve(id, "human");
  const results = await Promise.all(Array.from({ length: 20 }, async () => store.reserve(id, action)));
  assert.equal(results.filter((r) => r.ok).length, 1);
});
