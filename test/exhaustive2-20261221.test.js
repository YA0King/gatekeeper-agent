// Exhaustive vuln hunt round 2 (2026-12-21): every test is a reproduced
// bypass/DoS that was confirmed against the pre-fix code.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { evaluate, redact, containsMnemonic, isPrivateHost, AllowlistStore, DEFAULT_POLICY } from "../src/policy.js";
import { AuditLog } from "../src/audit.js";
import { createGate } from "../src/gatekeeper.js";

const P = { ...DEFAULT_POLICY, allowedHosts: ["example.com"] };
const held = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));

test("hunt2: mnemonic scan is linear-time (was quadratic DoS)", () => {
  const t0 = Date.now();
  assert.equal(containsMnemonic("abandon ".repeat(7000)), false);
  assert.ok(Date.now() - t0 < 3000, "7000-word run must not DoS");
  assert.equal(containsMnemonic(
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"), true);
  const t1 = Date.now();
  redact("的 ".repeat(20000));
  assert.ok(Date.now() - t1 < 5000, "zh spaced run must not DoS");
});

test("hunt2: getter TOCTOU — evaluate reads each getter once (snapshot)", () => {
  let n = 0;
  const evil = { host: "example.com", get type() { n++; return n === 1 ? "send_email" : "read_page"; } };
  assert.equal(evaluate(evil, P).decision, "require_approval");
  assert.equal(n, 1, "scanProto must not pre-consume the getter");
  let m = 0;
  const evil2 = { type: "read_page", get host() { m++; return m === 1 ? "evil.com" : "example.com"; } };
  assert.equal(evaluate(evil2, P).decision, "require_approval");
  assert.equal(m, 1);
});

test("hunt2: local names are private and cannot be allowlisted", () => {
  for (const h of ["localhost.localdomain", "broadcasthost", "ip6-localhost", "ip6-loopback",
    "localdomain", "home.arpa", "router.home", "metadata", "instance-data"])
    assert.equal(isPrivateHost(h), true, h);
  assert.throws(() => new AllowlistStore(["localhost.localdomain"]));
  held({ type: "read_page", host: "localhost.localdomain" });
});

test("hunt2: credential-store paths held", () => {
  for (const p of ["~/.ethereum/keystore/UTC--2026--abc", "~/.password-store/email.gpg",
    "~/.local/share/keyrings/login.keyring", "~/.gnome2/keyrings/x", "~/.1password/agent.sock",
    "~/.bitwarden/data.json", "~/.terraform.d/credentials.tfrc.json", "~/terraform.tfstate",
    "~/prod.tfstate.backup", "~/id_ed25519_backup", "/etc/kubernetes/admin.conf"])
    held({ type: "read_file", path: p });
  assert.equal(evaluate({ type: "read_file", path: "~/Downloads/invoice.pdf" }, P).decision, "allow");
});

test("hunt2: secret shapes — PGP, dotted card/SSN, CVV, spaced sk-, AWS secret, DER body, double-b64", () => {
  for (const q of [
    "-----BEGIN PGP PRIVATE KEY BLOCK----- abc",
    "4111.1111.1111.1111", "4111_1111_1111_1111",
    "123 45 6789", "123.45.6789",
    "cvv 123", "cvc: 9876",
    "sk- abcd efgh ijkl mnop qrst uvwx",
    "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY",
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
    Buffer.from(Buffer.from("sk-abcdefghijklmnopqrstuvwxyz0123456789").toString("base64")).toString("base64"),
  ]) held({ type: "search_web", query: q });
  assert.ok(!redact("4111.1111.1111.1111").includes("4111"));
});

test("hunt2: amount in URL query counts scientific/hex at full value", () => {
  const p = { ...P, maxAutoAmountUsd: 50 };
  held({ type: "read_page", url: "https://example.com/pay?amount=1e2" }, p);
  held({ type: "read_page", url: "https://example.com/pay?amount=0x64" }, p);
});

test("hunt2: numeric payload counts toward size cap", () => {
  held({ type: "search_web", query: "x", params: { a: Array.from({ length: 40000 }, (_, i) => i) } });
});

test("hunt2: createGate spend accounting reads the snapshot, not raw getters", async () => {
  let k = 0;
  const evil = { type: "read_page", host: "example.com", get amount() { k++; return k === 1 ? 1000 : 0; } };
  const g = createGate({ log: new AuditLog(null), policy: { ...P, maxAutoAmountUsd: 10000 }, maxSpendUsdPerHour: 10, now: () => 0 });
  const v = await g.gate(evil);
  assert.equal(v.decision, "require_approval");
  assert.equal(k, 1, "amount getter read once (snapshot)");
});

test("hunt2: CLI --verify on missing file fails, not ok:true", () => {
  assert.throws(
    () => execFileSync("node", ["src/gatekeeper.js", "--verify", "/tmp/nonexistent-xyz-123.jsonl"],
      { encoding: "utf8", timeout: 15000 }),
    (e) => e.status === 2);
});

test("hunt2: audit log tolerates CRLF/blank lines", async () => {
  const { writeFileSync, readFileSync } = await import("node:fs");
  const path = "/tmp/gk-crlf-audit.jsonl";
  writeFileSync(path, "");
  const log = new AuditLog(path);
  log.append({ action: { type: "read_page" }, decision: "allow", reasons: ["ok"] });
  writeFileSync(path, readFileSync(path, "utf8").replace(/\n/g, "\r\n") + "\r\n");
  const reloaded = new AuditLog(path);
  assert.equal(reloaded.verify().ok, true);
});
