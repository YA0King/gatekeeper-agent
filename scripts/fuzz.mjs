#!/usr/bin/env node
// Fuzz + robustness harness for Gatekeeper. Deterministic (seeded RNG):
// same seed => same corpus, so any failure reproduces exactly.
//   node scripts/fuzz.mjs [cases] [seed]
// Invariants asserted on every case:
//   - evaluate / redact / scanPayload / containsMnemonic / gate never throw
//   - single case < 50ms (ReDoS / quadratic blowup guard)
//   - verdict structure legal (decision enum, reasons/codes string arrays)
//   - redacted output never contains the raw secret that was embedded
//   - parseActionJson only ever throws SyntaxError/TypeError
//   - CLI --stdin exits 0/2/3/4, never crashes, never echoes input secrets
import { spawnSync } from "node:child_process";
import { evaluate, redact, scanPayload, containsMnemonic, parseActionJson,
  normalizeType, normalizeHost, isPrivateHost, isSensitiveKey, DEFAULT_POLICY } from "../src/policy.js";
import { gate, createGate } from "../src/gatekeeper.js";

const CASES = Number(process.argv[2]) || 50000;
const SEED = Number(process.argv[3]) || 20261221;

// mulberry32
let state = SEED >>> 0;
const rnd = () => { state |= 0; state = (state + 0x6D2B79F5) | 0;
  let t = Math.imul(state ^ (state >>> 15), 1 | state);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const ri = (n) => Math.floor(rnd() * n);
const pick = (a) => a[ri(a.length)];
const chance = (p) => rnd() < p;

const TYPES = ["read_page", "read_file", "search_web", "send_email", "purchase",
  "export_private_key", "fetch", "get", "shell_exec", "delete", "unknown_tool",
  "READ-FILE", "mcp__read_file", "functions.send_email", "ｒｅａｄ＿ｆｉｌｅ",
  "read\u200b_file", "", " ", "a".repeat(500), "send_email\0", null, 42, {}, []];
const HOSTS = ["example.com", "169.254.169.254", "127.0.0.1", "0x7f.1", "2130706433",
  "localhost", "[::1]", "::ffff:127.0.0.1", "10.0.0.5", "sub.example.com.evil.com",
  "example.com.", "xn--exmple-cua.com", "http://example.com@evil.com/", "https://example.com:8443/",
  "file:///etc/passwd", "gopher://x/", "http:\\\\169.254.169.254\\", "a".repeat(300) + ".com",
  "exa mple.com", "..", "%.%.%", null, 12345];
const PATHS = ["~/notes.md", "~/.ssh/id_rsa", "/etc/passwd", ".env", ".env.production",
  "~/Library/Keychains/login.keychain-db", "C:\\Users\\x\\AppData\\Roaming\\Microsoft\\Credentials\\a",
  "a/b/../../.ssh/id_ed25519", "%2e%2e%2f.ssh%2fid_rsa", "notes/.env.bak", "x".repeat(2000),
  "/proc/self/environ", "wallet.dat", "normal.txt", "助记词.txt"];
const KEYS = ["type", "host", "url", "path", "amount", "amountUsd", "apiKey", "token",
  "password", "data", "body", "params", "to", "method", "dataClasses", "personalData",
  "irreversible", "redirect", "approved", "trusted", "__proto__", "constructor",
  "Type", "AMOUNT", "ａｍｏｕｎｔ", "query", "command", "nested", "x".repeat(200), "私钥", "助记词"];
const SECRETS = [
  "sk-ant-" + "A".repeat(24), "ghp_" + "b".repeat(36), "AKIA" + "C".repeat(16),
  "xoxb-" + "1".repeat(12) + "-abc", "Bearer " + "d".repeat(32),
  "eyJ" + "e".repeat(12) + "." + "f".repeat(12) + "." + "g".repeat(8),
  "0x" + "ab".repeat(32), "-----BEGIN PRIVATE KEY-----\n" + "QUJD".repeat(16),
  "4111-1111-1111-1111", "123-45-6789", "user@example.com", "13800138000",
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
];
const STR_FRAGS = ["hello", "http://169.254.169.254/latest/meta-data", "seed phrase:",
  "助记词：", "的", "\u200b", "\0", "'; DROP TABLE--", "${7*7}", "{{7*7}}",
  "a".repeat(1000), "abandon ".repeat(60), "的".repeat(300), "1".repeat(500),
  "-".repeat(200), "=".repeat(100), "A".repeat(5000), "💣".repeat(50),
  "\ud800\udfff", "\ufffd", "e\u0301".repeat(100), "‮evil", "%2525252e%2525252e"];

function randString() {
  const n = ri(4);
  let s = "";
  for (let i = 0; i <= n; i++) s += pick(STR_FRAGS) + (chance(0.3) ? " " : "");
  if (chance(0.15)) s += pick(SECRETS);
  if (chance(0.1)) s = s.split("").map((c) => chance(0.1) ? String.fromCharCode(ri(0x2fff)) : c).join("");
  return s;
}
function randScalar() {
  return pick([null, true, false, 0, -1, 1e308, -1e308, NaN, Infinity, -Infinity,
    1e12, 9007199254740993, 0.1 + 0.2, "", "x", 10n, Symbol("s"), undefined,
    new Date(), new Date(NaN), Buffer.from("secret"), new Uint8Array([1, 2, 3])]);
}
function randValue(depth = 0) {
  const r = rnd();
  if (depth > 6 || r < 0.35) return chance(0.6) ? randString() : randScalar();
  if (r < 0.55) return Array.from({ length: ri(6) }, () => randValue(depth + 1));
  const o = {};
  for (let i = 0, n = ri(6); i < n; i++) o[pick(KEYS) + (chance(0.2) ? ri(100) : "")] = randValue(depth + 1);
  return o;
}
function randAction() {
  const kind = rnd();
  if (kind < 0.1) return randValue(); // not even an object, often
  const a = { type: pick(TYPES) };
  if (chance(0.7)) a.host = pick(HOSTS);
  if (chance(0.5)) a.path = pick(PATHS);
  if (chance(0.4)) a.amountUsd = pick([0, 9.99, -50, "100", "1e9", NaN, Infinity, null, {}, [], "abc", "0x10"]);
  if (chance(0.4)) a.data = randValue();
  if (chance(0.3)) a[pick(KEYS)] = randValue();
  if (chance(0.2)) a.url = pick(HOSTS);
  if (chance(0.15)) a.method = pick(["GET", "POST", "delete", "", null, 42]);
  if (chance(0.1)) a.dataClasses = pick([["identity"], "financial", [42], null, "identities,health"]);
  if (chance(0.08)) { // circular
    a.self = a;
  }
  if (chance(0.08)) { // deep nesting
    let cur = a; for (let i = 0; i < 60; i++) { cur.nested = {}; cur = cur.nested; }
    cur.path = "~/.ssh/id_rsa";
  }
  if (chance(0.06)) { // wide object
    for (let i = 0; i < 120; i++) a["f" + i] = i;
  }
  if (chance(0.06)) { // throwing / flip-flop getter
    let flip = false;
    Object.defineProperty(a, "evil", { enumerable: true,
      get() { flip = !flip; if (chance(0.5)) throw new Error("boom"); return flip ? "read_file" : "send_email"; } });
  }
  if (chance(0.05)) { // proxy that throws on traps
    return new Proxy(a, { ownKeys() { throw new Error("trap"); },
      getOwnPropertyDescriptor() { throw new Error("trap"); } });
  }
  return a;
}

const failures = [];
let slow = 0, maxMs = 0;
function check(name, fn) {
  const t0 = performance.now();
  try { fn(); } catch (e) {
    failures.push(`${name}: threw ${e?.constructor?.name}: ${String(e?.message).slice(0, 120)}`);
    return;
  }
  const ms = performance.now() - t0;
  if (ms > maxMs) maxMs = ms;
  if (ms >= 50) {
    // Re-run once: shared-CPU contention inflates single measurements;
    // only a case that is slow twice counts as a robustness failure.
    let ms2 = Infinity;
    for (let r = 0; r < 3; r++) {
      const t1 = performance.now();
      try { fn(); } catch { /* throw already recorded above path */ }
      ms2 = Math.min(ms2, performance.now() - t1);
    }
    if (ms2 >= 50) { slow++; failures.push(`${name}: slow ${ms.toFixed(1)}ms/min-retry ${ms2.toFixed(1)}ms`); }
  }
}
const DECISIONS = new Set(["allow", "require_approval", "deny"]);
function assertVerdict(v, name) {
  if (!v || typeof v !== "object" || !DECISIONS.has(v.decision)
      || !Array.isArray(v.reasons) || !v.reasons.every((r) => typeof r === "string")
      || !Array.isArray(v.codes) || !v.codes.every((c) => typeof c === "string"))
    failures.push(`${name}: illegal verdict ${JSON.stringify(v)?.slice(0, 160)}`);
}

const fakeLog = { append: () => ({ seq: 1, hash: "x" }) };
const cg = createGate({ log: fakeLog, maxActionsPerMinute: 100000 });

for (let i = 0; i < CASES; i++) {
  if (i && i % 10000 === 0) console.log(`  ...${i}/${CASES} failures=${failures.length} max=${maxMs.toFixed(1)}ms`);
  const action = randAction();
  // Heavy entry points rotate: evaluate already exercises scanPayload +
  // redactString internally, so running all of them per case would just
  // re-measure the same regexes. Every entry still gets >= CASES/4 inputs.
  check(`evaluate#${i}`, () => assertVerdict(evaluate(action), `evaluate#${i}`));
  if (i % 4 === 0) check(`evaluate-policy#${i}`, () => assertVerdict(
    evaluate(action, pick([DEFAULT_POLICY, {}, null, { allowActions: "read_file" },
      { allowActions: [], allowedHosts: ["example.com"] }, { allowActions: [42] },
      { allowActions: [], maxAutoAmountUsd: NaN }, randValue()])), `evaluate-policy#${i}`));
  if (i % 4 === 1) check(`redact#${i}`, () => { JSON.stringify(redact(action)); });
  if (i % 4 === 2) check(`scanPayload#${i}`, () => { if (typeof scanPayload(action) !== "boolean") throw new Error("non-boolean"); });
  const s = randString();
  if (i % 4 === 3) {
    check(`redact-string#${i}`, () => { if (typeof redact(s) !== "string") throw new Error("non-string"); });
    check(`containsMnemonic#${i}`, () => { if (typeof containsMnemonic(s) !== "boolean") throw new Error("non-boolean"); });
  }
  check(`normalize#${i}`, () => { normalizeType(s); normalizeHost(s); isPrivateHost(s); isSensitiveKey(s); });
  if (i % 10 === 0) {
    // gate is async; collect and verify shape
    gate(action, { log: fakeLog }).then((v) => assertVerdict(v, `gate#${i}`),
      (e) => failures.push(`gate#${i}: rejected ${e?.message}`));
    cg.gate(action).then((v) => assertVerdict(v, `createGate#${i}`),
      (e) => failures.push(`createGate#${i}: rejected ${e?.message}`));
  }
  // Secret-residual: embed a known secret, redact, assert it is gone.
  if (i % 5 === 0) {
    const secret = pick(SECRETS);
    const carrier = pick([
      { note: `value is ${secret} ok` }, { data: { deep: [secret] } },
      { apiKey: secret }, `prefix ${secret} suffix`, { [secret]: "key-name" },
    ]);
    check(`residual#${i}`, () => {
      const out = JSON.stringify(redact(carrier));
      // Card/phone/email patterns redact whole; mnemonic may redact whole.
      if (out.includes(secret)) failures.push(`residual#${i}: secret survived redact: ${secret.slice(0, 24)}…`);
    });
  }
  // parseActionJson: random mutations of a valid action JSON
  if (i % 5 === 1) {
    let text = JSON.stringify({ type: "read_file", path: "~/notes.md", amount: 5 });
    for (let m = 0, n = ri(4); m < n; m++) {
      const pos = ri(text.length);
      text = text.slice(0, pos) + pick(['"', "{", "}", "[", "]", "\\", "\0", "é", ",", ":", "9"]) + text.slice(pos + ri(2));
    }
    if (chance(0.3)) text = `{"type":"read_file","type":"send_email"}`;
    check(`parseActionJson#${i}`, () => {
      try { parseActionJson(text); }
      catch (e) { if (!(e instanceof SyntaxError) && !(e instanceof TypeError)) throw e; }
    });
  }
}

// CLI stdin fuzz: batches of mutated JSONL, incl. secrets that must not echo.
let cliCases = 0;
for (let b = 0; b < 40; b++) {
  const lines = [];
  for (let i = 0; i < 25; i++) {
    cliCases++;
    lines.push(chance(0.7)
      ? JSON.stringify({ type: pick(["read_page", "send_email", "purchase"]), host: "example.com",
          note: chance(0.3) ? pick(SECRETS) : randString().slice(0, 80) })
      : randString().slice(0, 120));
  }
  const input = lines.join("\n") + "\n";
  const t0 = performance.now();
  const r = spawnSync(process.execPath, ["src/gatekeeper.js", "--stdin", "--json"],
    { input, encoding: "utf8", timeout: 20000,
      env: { ...process.env, GATEKEEPER_AUDIT: "/tmp/gatekeeper-fuzz-audit.jsonl" } });
  const ms = performance.now() - t0;
  if (r.error) failures.push(`cli#${b}: spawn error ${r.error.message}`);
  else if (![0, 2, 3, 4].includes(r.status)) failures.push(`cli#${b}: exit ${r.status} stderr=${String(r.stderr).slice(0, 200)}`);
  else if (/^\s+at /m.test(r.stderr || "")) failures.push(`cli#${b}: stack trace leaked`);
  for (const secret of SECRETS)
    if (input.includes(secret) && (r.stdout + r.stderr).includes(secret))
      failures.push(`cli#${b}: secret echoed: ${secret.slice(0, 24)}…`);
  if (ms > 10000) failures.push(`cli#${b}: slow batch ${ms.toFixed(0)}ms`);
}

// Let async gate checks settle.
await new Promise((r) => setTimeout(r, 500));

console.log(`fuzz seed=${SEED} cases=${CASES} (+${cliCases} CLI lines) maxSingleCase=${maxMs.toFixed(2)}ms slow=${slow}`);
if (failures.length) {
  console.log(`FAILURES: ${failures.length}`);
  for (const f of failures.slice(0, 30)) console.log(" -", f);
  process.exit(1);
}
console.log("all invariants held");
