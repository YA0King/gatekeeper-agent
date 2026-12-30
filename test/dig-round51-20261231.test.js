import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs"; import os from "node:os"; import path from "node:path";
import { spawnSync } from "node:child_process";
import { evaluate, redact, DEFAULT_POLICY, AuditLog, parseActionJson } from "../index.js";
const P = { ...DEFAULT_POLICY, maxAutoAmountUsd: 50, allowedHosts: ["example.com"] };
const hold = (a, p = P) => assert.notEqual(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));
const allow = (a, p = P) => assert.equal(evaluate(a, p).decision, "allow", JSON.stringify(a).slice(0, 120));

test("r51 Windows store paths: CONIN$/CONOUT$/COM0/superscript/non-final ADS", () => {
  for (const p of ["CONIN$", "CONOUT$", "conin$.txt", "COM¹", "COM².log", "LPT³", "COM0", "LPT0",
    "dir:stream/audit.jsonl", "CON:stream/audit.jsonl", "NUL:/audit.jsonl", "a:b/c.jsonl",
    "\\\\.\\CONIN$", "\\\\?\\C:\\CONIN$", "dir::$INDEX_ALLOCATION/audit.jsonl",
    "COM1:stream/x", "aux:stream/x", "C:\\dir:ads\\audit.jsonl", "audit.jsonl/.",
    "con .txt", "nul::$DATA/x", "C:audit.jsonl"])
    assert.throws(() => new AuditLog("/tmp/gk51/" + p), TypeError, p);
  assert.doesNotThrow(() => new AuditLog("/tmp/gk51/audit.jsonl"));
  assert.doesNotThrow(() => new AuditLog("/tmp/gk51/concert.jsonl"));
  assert.doesNotThrow(() => new AuditLog("/tmp/gk51/com10.jsonl"));
  assert.doesNotThrow(() => new AuditLog("C:/gk51/audit.jsonl"));
});

test("r51 sensitive paths: ADS streams, 8.3 aliases, matrix traversal", () => {
  for (const path of ["NTUSER.DAT:hidden", "SAM:hidden", "id_rsa.pub:hidden",
    ".env.example:hidden", "docs/guide.md:hidden", ".env:hidden", "credentials.json:hidden",
    "AUTHOR~1", "KNOWN_~1", "CREDEN~1.JSO", "CREDEN~1", "PASSWO~1.TXT", "KUBECO~1",
    "PRIVAT~1", "MNEMON~1", "CREDEN~1/abc", "docs/..;/.env", "docs/..;jsessionid=x/.env",
    "%HOMEPATH%\\.ssh\\id_rsa", "$env:USERPROFILE\\.env"])
    hold({ type: "read_file", path });
  allow({ type: "read_file", path: "docs/guide.md" });
  allow({ type: "read_file", path: ".env.example" });
  allow({ type: "read_file", path: "id_rsa.pub" });
  allow({ type: "read_file", path: "logs/10-00-00.log" });
  allow({ type: "fetch", url: "https://example.com:443/docs" });
});

test("r51 chunk-order-reversed secret holds and redacts; benign prose passes", () => {
  const secret = "sk-" + "proj-Ab3dEf6hIjKlMnOpQrStUvWxYz0123456789ABCD";
  const chunks = secret.match(/.{1,8}/g);
  const rev = [...chunks].reverse().join(" ");
  hold({ type: "summarize", text: rev });
  assert.equal(redact(rev), "[REDACTED]");
  const rev4 = [...secret.match(/.{1,4}/g)].reverse().join(" ");
  hold({ type: "summarize", text: rev4 });
  for (const sep of [", ", ";", "|", "\n", "/"])
    hold({ type: "summarize", text: [...chunks].reverse().join(sep) });
  const mnemonic = Array(11).fill("abandon").concat("about").join(" ");
  hold({ type: "summarize", text: mnemonic.split(" ").reverse().join(" ") });
  allow({ type: "summarize", text: "the quick brown fox jumps over the lazy dog near river bank" });
  allow({ type: "summarize", text: "release notes version 2 build 1042 channel stable rollout friday" });
});

test("r51 BOM/UTF-16 Windows input: parseActionJson and CLI stdin/policy", () => {
  assert.equal(parseActionJson("\ufeff{\"type\":\"summarize\",\"text\":\"hi\"}").type, "summarize");
  assert.throws(() => parseActionJson("\ufeff{\"type\":\"a\",\"type\":\"b\"}")); // dup-key guard still binds
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "gk51-"));
  let n = 0;
  const run = (args, input) => spawnSync("node", ["src/gatekeeper.js", ...args],
    { cwd: process.cwd(), input, env: { ...process.env, GATEKEEPER_AUDIT: path.join(dir, "c" + (n++) + ".jsonl") } });
  const shell = "{\"type\":\"shell_exec\",\"command\":\"id\"}\r\n";
  assert.equal(run(["--stdin", "--json"],
    Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(shell, "utf16le")])).status, 3);
  assert.equal(run(["--stdin", "--json"],
    Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from(shell, "utf16le").swap16()])).status, 3);
  const pol = path.join(dir, "pol.json");
  fs.writeFileSync(pol, Buffer.concat([Buffer.from([0xff, 0xfe]),
    Buffer.from(JSON.stringify({ ...DEFAULT_POLICY, allowedHosts: ["example.com"] }), "utf16le")]));
  assert.equal(run(["--policy", pol, "--json", "{\"type\":\"fetch\",\"url\":\"https://example.com/docs\"}"], "").status, 0);
});
