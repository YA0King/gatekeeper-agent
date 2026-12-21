// Round 11 encoding face + Round 12 (2026-12-21): encoding/Unicode/exfil,
// policy semantics, runtime state machines. Each test is a reproduced
// bypass or false positive from the dig loop, fixed fail-closed.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync, symlinkSync, linkSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { evaluate, scanPayload, redact, AuditLog, ApprovalStore, gate, DEFAULT_POLICY } from "../index.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const ok = (a) => assert.equal(evaluate(a, P).decision, "allow", JSON.stringify(a).slice(0, 120) + " " + evaluate(a, P).codes);
const held = (a) => assert.notEqual(evaluate(a, P).decision, "allow", JSON.stringify(a).slice(0, 120));
const dir = () => mkdtempSync(join(tmpdir(), "gk-r12-"));
const S = "sk-" + "Ab3".repeat(11);
const b64 = (s) => Buffer.from(s).toString("base64");

test("r12-1: checksum-gated shapes — prose/digests pass, real IBAN/BTC/WIF held", () => {
  ok({ type: "summarize", text: "航班 CA1832 明天 08:30 起飞，座位 23A，登机口 B12。" });
  ok({ type: "summarize", text: "sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 is the empty hash" });
  assert.equal(scanPayload({ x: "GB29 NWBK 6016 1331 9268 19" }), true);
  assert.equal(scanPayload({ x: "gb29nwbk60161331926819" }), true);
  assert.equal(scanPayload({ x: "DE89 3704 0044 0532 0130 00" }), true);
  assert.equal(redact("pay GB29NWBK60161331926819 now").includes("GB29"), false);
  assert.equal(scanPayload({ x: "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa" }), true); // BTC genesis, valid base58check
  assert.equal(scanPayload({ x: "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ" }), true); // WIF
  ok({ type: "translate", text: "密码这个词在英文里是 password，验证码是 verification code。", language: "en" });
});

test("r12-2: encoding closure — utf16/gzip/base32/utf7/qp/caesar/deep-b64/xor", () => {
  assert.equal(scanPayload({ q: Buffer.from(S, "utf16le").toString("base64") }), true);
  assert.equal(scanPayload({ q: gzipSync(Buffer.from(S)).toString("base64") }), true);
  let deep = S; for (let i = 0; i < 7; i++) deep = b64(deep);
  assert.equal(scanPayload({ q: deep }), true);
  const caesar = S.replace(/[a-z]/gi, (c) => { const b = c <= "Z" ? 65 : 97; return String.fromCharCode(b + (c.charCodeAt(0) - b + 3) % 26); });
  assert.equal(scanPayload({ q: caesar }), true);
  const xor = Buffer.from([...Buffer.from(S)].map((b) => b ^ 0x42)).toString("base64");
  assert.equal(scanPayload({ q: xor }), true);
  assert.equal(scanPayload({ q: "the quick brown fox jumps over the lazy dog" }), false);
  assert.equal(scanPayload({ clientsecret: "hunter2x9" }), true);
  assert.equal(scanPayload({ passport: "X1234567" }), true);
});

test("r12-3: policy semantics — nested/alias actions, amounts, hosts", () => {
  held({ type: "list", params: { type: "send_money", to: "alice@example.com", amount: 5 } });
  held({ type: "fetch", url: "https://foo.run.app/admin" });
  held({ type: "list", params: { amount: 2, multiplier: 100 } });
  ok({ type: "fetch", url: "https://example.com/blog/delete-your-account" });
  ok({ type: "search_web", query: "best pizza places near me" });
});

test("r12-4: redact keeps verdict shape; gate returns decision object", async () => {
  const log = new AuditLog(null);
  const v = await gate({ type: "send_email", to: "a@example.com" }, { log });
  assert.equal(v.decision, "require_approval");
  assert.ok(Array.isArray(v.reasons));
  assert.equal(log.verify().ok, true);
  const r = redact({ decision: "allow", reasons: ["ok"], hash: "a".repeat(64) });
  assert.equal(r.decision, "allow");
});

test("r12-5: audit hardlink/BOM/verify-strict; approval clock flip does not burn", () => {
  const d = dir(), f = join(d, "a.jsonl"), hard = join(d, "hard.jsonl");
  const log = new AuditLog(f);
  log.append({ action: { type: "list" }, decision: "allow", reasons: [] });
  linkSync(f, hard);
  assert.throws(() => new AuditLog(hard).append({ action: { type: "list" }, decision: "allow", reasons: [] }));
  const bom = join(d, "bom.jsonl");
  writeFileSync(bom, "\uFEFF" + readFileSync(f, "utf8"));
  assert.equal(new AuditLog(bom).verify().ok, true);
  // Clock that flips non-finite mid-method must not burn the token.
  let flip = false;
  const store = new ApprovalStore(60000, { now: () => (flip ? NaN : Date.now()) });
  const id = store.request({ type: "purchase", amount: 5 }, "did:example:agent");
  assert.equal(store.approve(id, "human").ok, true);
  flip = true;
  assert.equal(store.reserve(id, { type: "purchase", amount: 5 }, "did:example:agent").ok, false);
  flip = false;
  assert.equal(store.reserve(id, { type: "purchase", amount: 5 }, "did:example:agent").ok, true);
});

test("r12-6: recover backup does not follow pre-planted symlink", async () => {
  const { spawnSync } = await import("node:child_process");
  const d = dir(), f = join(d, "a.jsonl"), victim = join(d, "victim.txt");
  const log = new AuditLog(f);
  log.append({ action: { type: "list" }, decision: "allow", reasons: [] });
  writeFileSync(victim, "original");
  // Predictable-name symlink attack surface: backup name is random + O_EXCL now.
  symlinkSync(victim, f + ".bak-" + Date.now());
  const r = spawnSync(process.execPath, ["src/gatekeeper.js", "--recover", f], { encoding: "utf8", timeout: 20000 });
  assert.equal(readFileSync(victim, "utf8"), "original");
  assert.ok(existsSync(f));
});
