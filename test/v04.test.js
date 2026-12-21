// v0.4: BIP39 mnemonic detection, credential-store paths, velocity caps,
// CLI stdin/JSON/exit codes.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { evaluate, redact, scanPayload, containsMnemonic, createGate, AuditLog, DEFAULT_POLICY } from "../index.js";

const pol = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
// Well-known BIP39 test vectors (public, zero entropy) — not real funds.
const MN12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const MN24 = "abandon ".repeat(23) + "art";

test("mnemonic: checksum-valid 12/24-word phrases held and redacted", () => {
  assert.equal(containsMnemonic(MN12), true);
  assert.equal(containsMnemonic(MN24), true);
  assert.equal(scanPayload({ type: "search_web", query: MN12 }), true);
  assert.equal(evaluate({ type: "search_web", query: MN12 }, pol).decision, "require_approval");
  assert.ok(!redact(MN12).includes("abandon"));
  assert.ok(!JSON.stringify(redact({ note: "backup: " + MN24 })).includes("abandon"));
});

test("mnemonic: ordinary prose and bad-checksum word runs not flagged", () => {
  const prose = "the quick brown fox jumps over the lazy dog near the river bank today";
  assert.equal(containsMnemonic(prose), false);
  const badChecksum = "abandon ".repeat(11) + "abandon"; // all words valid, checksum wrong
  assert.equal(containsMnemonic(badChecksum), false);
  assert.equal(evaluate({ type: "search_web", query: "best free hackathons this month" }, pol).decision, "allow");
});

test("mnemonic: context-labelled phrase caught even with a typo word", () => {
  assert.equal(containsMnemonic("seed phrase: abandon ability able about above absent absorb abstract absurd abuse access accident"), true);
});

test("credential-store paths held: macOS Keychain, Windows Credential Manager, browser profiles", () => {
  for (const path of [
    "~/Library/Keychains/login.keychain-db",
    "C:\\Users\\x\\AppData\\Roaming\\Microsoft\\Credentials\\A1B2",
    "~/.mozilla/firefox/abcd.default/logins.json",
    "/home/u/.config/google-chrome/Default/Login Data",
  ]) {
    const v = evaluate({ type: "read_file", path }, pol);
    assert.equal(v.decision, "require_approval", path);
    assert.ok(v.codes.includes("SENSITIVE_PATH"), path + " " + v.codes);
  }
  assert.equal(evaluate({ type: "read_file", path: "~/notes.md" }, pol).decision, "allow");
});

test("velocity cap: runaway loop held after per-minute budget, recovers after window", async () => {
  let t = 1_000_000;
  const { gate, stats } = createGate({ log: new AuditLog(null), policy: pol, maxActionsPerMinute: 3, now: () => t });
  for (let i = 0; i < 3; i++)
    assert.equal((await gate({ type: "read_page", host: "example.com" })).decision, "allow");
  const held = await gate({ type: "read_page", host: "example.com" });
  assert.equal(held.decision, "require_approval");
  assert.ok(held.codes.includes("VELOCITY_LIMIT"));
  t += 61_000;
  assert.equal((await gate({ type: "read_page", host: "example.com" })).decision, "allow");
  assert.equal(stats().actionsLastMinute, 1);
});

test("spend velocity: cumulative allowed spend over hourly cap held", async () => {
  const policy = { ...pol, maxAutoAmountUsd: 100 };
  const { gate } = createGate({ log: new AuditLog(null), policy, maxSpendUsdPerHour: 50 });
  const buy = { type: "read_page", host: "example.com", amountUsd: 30 };
  assert.equal((await gate(buy)).decision, "allow");
  const second = await gate(buy);
  assert.equal(second.decision, "require_approval");
  assert.ok(second.codes.includes("SPEND_VELOCITY"));
});

test("CLI: --stdin --json verdicts and exit codes", () => {
  const cwd = mkdtempSync(join(tmpdir(), "gk-"));
  const input = [
    JSON.stringify({ type: "search_web", query: "hackathons" }),
    JSON.stringify({ type: "purchase", amountUsd: 9.99 }),
  ].join("\n") + "\n";
  const r = spawnSync(process.execPath, ["src/gatekeeper.js", "--stdin", "--json"],
    { input, cwd: new URL("..", import.meta.url).pathname, env: { ...process.env, GATEKEEPER_AUDIT: join(cwd, "a.jsonl") }, encoding: "utf8" });
  assert.equal(r.status, 3, r.stderr);
  const lines = r.stdout.trim().split("\n").map((l) => JSON.parse(l));
  assert.equal(lines[0].decision, "allow");
  assert.equal(lines[1].decision, "require_approval");
  const deny = spawnSync(process.execPath, ["src/gatekeeper.js", "--json", '{"type":"export_private_key"}'],
    { cwd: new URL("..", import.meta.url).pathname, env: { ...process.env, GATEKEEPER_AUDIT: join(cwd, "b.jsonl") }, encoding: "utf8" });
  assert.equal(deny.status, 4, deny.stderr);
});

test("quickstart example runs clean", () => {
  const out = execFileSync(process.execPath, ["examples/quickstart.mjs"],
    { cwd: new URL("..", import.meta.url).pathname, encoding: "utf8" });
  assert.match(out, /audit chain valid: true/);
  assert.match(out, /held for human approval/);
});
